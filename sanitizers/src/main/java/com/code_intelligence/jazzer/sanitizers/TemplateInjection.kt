/*
 * Copyright 2025 Code Intelligence GmbH
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.code_intelligence.jazzer.sanitizers

import com.code_intelligence.jazzer.api.FuzzerSecurityIssueHigh
import com.code_intelligence.jazzer.api.HookType
import com.code_intelligence.jazzer.api.Jazzer
import com.code_intelligence.jazzer.api.MethodHook
import com.code_intelligence.jazzer.api.MethodHooks
import java.lang.invoke.MethodHandle

/**
 * Detects server-side template injection (SSTI).
 *
 * - FreeMarker: Guides parsed templates and `?eval` expressions towards a canary variable reference
 *   and reports a finding when FreeMarker looks up the canary while rendering. This works regardless
 *   of hardening settings such as the `?new` class resolver.
 * - Thymeleaf: Guides templates and preprocessed expressions towards evaluating a canary variable
 *   expression and reports a finding when Thymeleaf evaluates it.
 */
@Suppress("unused_parameter", "unused")
object TemplateInjection {
    private const val SSTI_CANARY = "jazzerSsti"
    private const val THYMELEAF_INLINE_ATTACK = "[[\${$SSTI_CANARY}]]"
    private const val THYMELEAF_PREPROCESS_ATTACK = "__\${$SSTI_CANARY}__"

    private val FREEMARKER_ATTACKS =
        listOf(
            // Text and string literals, default syntax
            "\${$SSTI_CANARY}",
            // Text, all string literals and comments, in every tag and interpolation syntax
            "-->--]\"+$SSTI_CANARY+\"'+$SSTI_CANARY+'\${$SSTI_CANARY}[=$SSTI_CANARY]",
            // ?eval evaluates a single expression
            SSTI_CANARY,
            // noparse blocks (angle-bracket syntax)
            "</#noparse>\${$SSTI_CANARY}<#noparse>",
        )

    init {
        require(THYMELEAF_INLINE_ATTACK.length <= 64 && THYMELEAF_PREPROCESS_ATTACK.length <= 64) {
            "Thymeleaf injection must fit in a table of recent compares entry (64 bytes)"
        }
        require(FREEMARKER_ATTACKS.all { it.length <= 64 }) {
            "FreeMarker injection must fit in a table of recent compares entry (64 bytes)"
        }
    }

    /**
     * Guides template strings passed to Thymeleaf (e.g. when using a `StringTemplateResolver`)
     * towards an inlined expression.
     */
    @MethodHooks(
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "org.thymeleaf.ITemplateEngine",
            targetMethod = "process",
        ),
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "org.thymeleaf.ITemplateEngine",
            targetMethod = "processThrottled",
        ),
    )
    @JvmStatic
    fun hookThymeleafProcess(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any>,
        hookId: Int,
    ) {
        val template = arguments.getOrNull(0) as? String ?: return
        Jazzer.guideTowardsContainment(template, THYMELEAF_INLINE_ATTACK, hookId)
    }

    /**
     * Guides expressions that Thymeleaf preprocesses, e.g. Spring view names containing `::`,
     * towards a nested `__${...}__` expression.
     */
    @MethodHook(
        type = HookType.BEFORE,
        targetClassName = "org.thymeleaf.standard.expression.StandardExpressionPreprocessor",
        targetMethod = "preprocess",
        additionalClassesToHook = [
            "org.thymeleaf.standard.expression.StandardExpressionParser",
            "org.thymeleaf.standard.expression.AssignationUtils",
            "org.thymeleaf.standard.expression.ExpressionSequenceUtils",
            "org.thymeleaf.standard.expression.EachUtils",
        ],
    )
    @JvmStatic
    fun hookThymeleafPreprocess(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any>,
        hookId: Int,
    ) {
        val input = arguments.getOrNull(1) as? String ?: return
        Jazzer.guideTowardsContainment(input, THYMELEAF_PREPROCESS_ATTACK, hookId)
    }

    /**
     * Reports a finding when Thymeleaf evaluates the canary, which only appears in expressions
     * if fuzzer-controlled data was parsed as an expression.
     */
    @MethodHook(
        type = HookType.BEFORE,
        targetClassName = "org.thymeleaf.standard.expression.IStandardVariableExpressionEvaluator",
        targetMethod = "evaluate",
        additionalClassesToHook = [
            "org.thymeleaf.standard.expression.VariableExpression",
            "org.thymeleaf.standard.expression.SelectionVariableExpression",
        ],
    )
    @JvmStatic
    fun hookThymeleafEvaluate(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any>,
        hookId: Int,
    ) {
        val expression = arguments.getOrNull(1)?.toString() ?: return
        if (SSTI_CANARY in expression) {
            Jazzer.reportFindingFromHook(
                FuzzerSecurityIssueHigh(
                    "Server Side Template Injection\n" +
                        "Fuzzer-controlled data was evaluated as a Thymeleaf expression: $expression",
                ),
            )
        }
    }

    /**
     * Reports a finding when FreeMarker looks up the canary variable, which only happens if
     * fuzzer-controlled data was parsed as part of a template or an `?eval` expression.
     */
    @MethodHook(
        type = HookType.BEFORE,
        targetClassName = "freemarker.core.Environment",
        targetMethod = "getVariable",
        additionalClassesToHook = [
            "freemarker.core.Identifier",
            "freemarker.core.BuiltinVariable\$VarsHash",
        ],
    )
    @JvmStatic
    fun hookFreemarkerVariableLookup(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any>,
        hookId: Int,
    ) {
        if (arguments.getOrNull(0) == SSTI_CANARY) {
            Jazzer.reportFindingFromHook(
                FuzzerSecurityIssueHigh(
                    "Server Side Template Injection\n" +
                        "Fuzzer-controlled data was evaluated as a FreeMarker template",
                ),
            )
        }
    }

    /**
     * Guides all FreeMarker template source and `?eval` expressions towards a canary variable
     * reference. Every template creates its parser in its own constructor, regardless of whether it
     * is created directly, by a template loader or by `?interpret`. `?eval` creates a parser without
     * creating a template.
     */
    @MethodHook(
        type = HookType.BEFORE,
        targetClassName = "freemarker.core.FMParser",
        targetMethod = "<init>",
        additionalClassesToHook = [
            "freemarker.template.Template",
            "freemarker.core.BuiltInsForStringsMisc\$evalBI",
        ],
    )
    @JvmStatic
    fun hookFreemarkerParse(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any>,
        hookId: Int,
    ) {
        FREEMARKER_ATTACKS.forEach { Jazzer.guideTowardsContainment("", it, hookId) }
    }
}
