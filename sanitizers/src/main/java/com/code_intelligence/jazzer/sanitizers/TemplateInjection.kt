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
import java.io.Reader
import java.lang.invoke.MethodHandle

/**
 * Detects server-side template injection (SSTI).
 *
 * - FreeMarker: Guides parsed templates and `?eval` expressions towards a canary variable reference
 *   and reports a finding when FreeMarker looks up the canary while rendering. This works regardless
 *   of hardening settings such as the `?new` class resolver.
 * - Thymeleaf: Guides templates and preprocessed expressions towards evaluating a canary variable
 *   expression and reports a finding when Thymeleaf evaluates it.
 * - Velocity: Guides parsed templates towards a canary variable reference and reports a finding
 *   when Velocity looks up the canary while rendering.
 * - Pebble: Guides tokenized templates towards a canary variable reference and reports a finding
 *   when Pebble looks up the canary while rendering. Covers both the current
 *   `io.pebbletemplates.pebble` package and the `com.mitchellbosecke.pebble` package used by
 *   releases before 3.2.
 * - Jinjava: Guides parsed templates towards a canary variable reference and reports a finding
 *   when Jinjava looks up the canary while rendering. With Jinjava's default configuration, this also
 *   detects values that contain template code, as Jinjava renders the output of expressions again
 *   (nested interpretation).
 */
@Suppress("unused_parameter", "unused")
object TemplateInjection {
    private const val SSTI_CANARY = "jazzerSsti"
    private const val THYMELEAF_INLINE_ATTACK = "[[\${$SSTI_CANARY}]]"
    private const val THYMELEAF_PREPROCESS_ATTACK = "__\${$SSTI_CANARY}__"

    // Velocity only evaluates the canary if it lands outside of comments, unparsed blocks and
    // single-quoted strings, so all but the first entry break out of these contexts.
    private val VELOCITY_ATTACKS =
        listOf(
            // Text and double-quoted (interpolated) strings
            "\${$SSTI_CANARY}",
            // Comments, unparsed blocks and single-quoted strings in #set and #if
            "*#]]#\n'+\${$SSTI_CANARY}+'",
            // Single-quoted method arguments and list literals
            "',\${$SSTI_CANARY},'",
            // Single-quoted macro arguments
            "')\${$SSTI_CANARY}#set(\$x='",
        )

    // Pebble only evaluates the canary if it lands outside of comments, verbatim blocks and
    // string literals. Double-quoted strings interpolate #{...}.
    private val PEBBLE_ATTACKS =
        listOf(
            // Text; survives input filters that strip quotes
            "{{$SSTI_CANARY}}",
            // Text, single- and double-quoted strings and comments
            "#{$SSTI_CANARY}'~$SSTI_CANARY~'#}{{$SSTI_CANARY}}",
            // Verbatim blocks
            "{% endverbatim %}{{$SSTI_CANARY}}{% verbatim %}",
        )

    private val JINJAVA_ATTACKS =
        listOf(
            // Text and printed strings (nested interpretation); survives input filters that strip quotes
            "{{$SSTI_CANARY}}",
            // Text, single- and double-quoted strings and comments
            "\"~$SSTI_CANARY~\"'~$SSTI_CANARY~'#}{{$SSTI_CANARY}}",
            // Raw blocks
            "{% endraw %}{{$SSTI_CANARY}}{% raw %}",
        )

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
        require(VELOCITY_ATTACKS.all { it.length <= 64 }) {
            "Velocity injection must fit in a table of recent compares entry (64 bytes)"
        }
        require(PEBBLE_ATTACKS.all { it.length <= 64 }) {
            "Pebble injection must fit in a table of recent compares entry (64 bytes)"
        }
        require(JINJAVA_ATTACKS.all { it.length <= 64 }) {
            "Jinjava injection must fit in a table of recent compares entry (64 bytes)"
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
     * Reports a finding when Velocity looks up the canary variable, which only happens if
     * fuzzer-controlled data was parsed as part of a template.
     *
     * Velocity 2.x looks up variables via InternalContextAdapter, which only inherits `get` from
     * Context. Hooks on interfaces also apply to calls on interfaces extending them.
     */
    @MethodHook(
        type = HookType.BEFORE,
        targetClassName = "org.apache.velocity.context.Context",
        targetMethod = "get",
        additionalClassesToHook = ["org.apache.velocity.runtime.parser.node.ASTReference"],
    )
    @JvmStatic
    fun hookVelocityContextGet(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any>,
        hookId: Int,
    ) {
        if (arguments.getOrNull(0) == SSTI_CANARY) {
            Jazzer.reportFindingFromHook(
                FuzzerSecurityIssueHigh(
                    "Server Side Template Injection\n" +
                        "Fuzzer-controlled data was evaluated as a Velocity context key: $SSTI_CANARY",
                ),
            )
        }
    }

    /**
     * Guides all template source that Velocity parses (templates from resource loaders,
     * `Velocity.evaluate` and the `#evaluate` directive) towards a canary variable reference.
     */
    @MethodHook(
        type = HookType.BEFORE,
        targetClassName = "org.apache.velocity.runtime.RuntimeServices",
        targetMethod = "parse",
        additionalClassesToHook = [
            "org.apache.velocity.runtime.RuntimeInstance",
            "org.apache.velocity.runtime.RuntimeSingleton",
            "org.apache.velocity.Template",
            "org.apache.velocity.runtime.directive.Evaluate",
        ],
    )
    @JvmStatic
    fun hookVelocityParse(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any>,
        hookId: Int,
    ) {
        val source =
            when (val src = arguments.getOrNull(0)) {
                is String -> src
                // libFuzzer only uses the needle, so readers that can't be peeked at are still guided.
                is Reader -> if (src.markSupported()) peekMarkableReader(src, 64) else ""
                else -> return
            }
        VELOCITY_ATTACKS.forEach { Jazzer.guideTowardsContainment(source, it, hookId) }
    }

    /**
     * Guides all template source that Pebble compiles (`getTemplate` with any loader,
     * `getLiteralTemplate`, `include` and `extends`) towards a canary variable reference.
     */
    @MethodHooks(
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "io.pebbletemplates.pebble.lexer.Lexer",
            targetMethod = "tokenize",
            additionalClassesToHook = ["io.pebbletemplates.pebble.PebbleEngine"],
        ),
        // Pebble 2.x tokenizes templates in an anonymous cache loader.
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "com.mitchellbosecke.pebble.lexer.Lexer",
            targetMethod = "tokenize",
            additionalClassesToHook = [
                "com.mitchellbosecke.pebble.PebbleEngine",
                "com.mitchellbosecke.pebble.PebbleEngine\$1",
            ],
        ),
    )
    @JvmStatic
    fun hookPebbleTokenize(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any>,
        hookId: Int,
    ) {
        // libFuzzer only uses the needle, so there's no need to peek at the Reader.
        PEBBLE_ATTACKS.forEach { Jazzer.guideTowardsContainment("", it, hookId) }
    }

    /**
     * Reports a finding when Pebble looks up the canary variable, which only happens if
     * fuzzer-controlled data was compiled as part of a template. This works regardless of the
     * configured method access validator.
     */
    @MethodHooks(
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "io.pebbletemplates.pebble.template.ScopeChain",
            targetMethod = "get",
            additionalClassesToHook = ["io.pebbletemplates.pebble.node.expression.ContextVariableExpression"],
        ),
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "com.mitchellbosecke.pebble.template.ScopeChain",
            targetMethod = "get",
            additionalClassesToHook = ["com.mitchellbosecke.pebble.node.expression.ContextVariableExpression"],
        ),
    )
    @JvmStatic
    fun hookPebbleVariableLookup(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any>,
        hookId: Int,
    ) {
        if (arguments.getOrNull(0) == SSTI_CANARY) {
            Jazzer.reportFindingFromHook(
                FuzzerSecurityIssueHigh(
                    "Server Side Template Injection\n" +
                        "Fuzzer-controlled data was evaluated as a Pebble template",
                ),
            )
        }
    }

    // All template text (render, include, import, from, extends) is parsed by a TreeParser,
    // which only JinjavaInterpreter.parse creates.
    @MethodHook(
        type = HookType.BEFORE,
        targetClassName = "com.hubspot.jinjava.tree.TreeParser",
        targetMethod = "<init>",
        additionalClassesToHook = ["com.hubspot.jinjava.interpret.JinjavaInterpreter"],
    )
    @JvmStatic
    fun hookJinjavaParse(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any>,
        hookId: Int,
    ) {
        JINJAVA_ATTACKS.forEach { Jazzer.guideTowardsContainment("", it, hookId) }
    }

    // Template variables are resolved through retraceVariable; both overloads take the name first.
    @MethodHook(
        type = HookType.BEFORE,
        targetClassName = "com.hubspot.jinjava.interpret.JinjavaInterpreter",
        targetMethod = "retraceVariable",
        additionalClassesToHook = [
            "com.hubspot.jinjava.el.JinjavaInterpreterResolver",
            // Resolves bare tag arguments, e.g. {% include name %}
            "com.hubspot.jinjava.interpret.JinjavaInterpreter",
            "com.hubspot.jinjava.lib.tag.CycleTag",
            "com.hubspot.jinjava.lib.tag.IfchangedTag",
            "com.hubspot.jinjava.lib.tag.eager.EagerCycleTag",
            "com.hubspot.jinjava.lib.tag.eager.EagerSetTagStrategy",
            "com.hubspot.jinjava.util.EagerExpressionResolver",
        ],
    )
    @JvmStatic
    fun hookJinjavaVariableLookup(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any>,
        hookId: Int,
    ) {
        if (arguments.getOrNull(0) == SSTI_CANARY) {
            Jazzer.reportFindingFromHook(
                FuzzerSecurityIssueHigh(
                    "Server Side Template Injection\n" +
                        "Fuzzer-controlled data was evaluated as a Jinjava template",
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
