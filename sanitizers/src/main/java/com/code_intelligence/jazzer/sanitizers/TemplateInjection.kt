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
import java.lang.invoke.MethodHandle

/**
 * Detects server-side template injection (SSTI).
 *
 * - FreeMarker: Guides parsed templates and `?eval` expressions towards a canary variable reference
 *   and reports a finding when FreeMarker looks up the canary while rendering. This works regardless
 *   of hardening settings such as the `?new` class resolver.
 */
@Suppress("unused_parameter", "unused")
object TemplateInjection {
    private const val SSTI_CANARY = "jazzerSsti"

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
        require(FREEMARKER_ATTACKS.all { it.length <= 64 }) {
            "FreeMarker injection must fit in a table of recent compares entry (64 bytes)"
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
