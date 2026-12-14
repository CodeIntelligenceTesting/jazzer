/*
 * Copyright 2024 Code Intelligence GmbH
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.code_intelligence.jazzer.sanitizers

import com.code_intelligence.jazzer.api.FuzzerSecurityIssueCritical
import com.code_intelligence.jazzer.api.FuzzerSecurityIssueHigh
import com.code_intelligence.jazzer.api.HookType
import com.code_intelligence.jazzer.api.Jazzer
import com.code_intelligence.jazzer.api.MethodHook
import com.code_intelligence.jazzer.api.MethodHooks
import java.lang.invoke.MethodHandle

/**
 * Detects injectable inputs to an expression language interpreter which may lead to remote code execution.
 *
 * JEXL 3 scripts, expressions and templates are detected regardless of the API they are created
 * with: All source that JEXL 3 parses is guided towards a reference to a canary variable and a
 * finding is reported when JEXL successfully parses a source that references it. As JEXL 3.3 and
 * later don't allow calls to arbitrary Java methods by default, the finding is only critical if
 * the engine's permissions allow them.
 */
@Suppress("unused_parameter", "unused")
object ExpressionLanguageInjection {
    /**
     * Try to call the el() method of the honeypot class.
     */
    private const val EXPRESSION_LANGUAGE_ATTACK =
        "\${Byte.class.forName(\"$HONEYPOT_CLASS_NAME\").getMethod(\"el\").invoke(null)}"
    private const val SPRING_EXPRESSION_LANGUAGE_ATTACK = "T($HONEYPOT_CLASS_NAME).el()"
    private const val ELPROCESSOR_JEXL_LANGUAGE_ATTACK =
        "\"\".getClass().forName(\"$HONEYPOT_CLASS_NAME\").getMethod(\"el\").invoke(null)"
    private const val OGNL_LANGUAGE_ATTACK = "@$HONEYPOT_CLASS_NAME@el()"
    private const val MVEL_ATTACK = "Runtime.getRuntime().exec(\"jazze\")"

    private const val JEXL_CANARY = "jazzerJexl"

    // JEXL only parses the canary as an identifier if it lands in code, a template expression or
    // an interpolated (backquoted) string, so most entries break out of other contexts.
    private val JEXL_ATTACKS =
        listOf(
            // Code; survives input filters that only allow identifier characters
            JEXL_CANARY,
            // Single-quoted strings
            "'+$JEXL_CANARY+'",
            // Double-quoted strings
            "\"+$JEXL_CANARY+\"",
            // Interpolated strings and template text
            "\${$JEXL_CANARY}",
            // Line comments; line breaks don't end statements
            "\n$JEXL_CANARY;\n",
            // Block comments
            "*/$JEXL_CANARY;/*",
            // Regular expression literals
            "/+$JEXL_CANARY+~/",
        )

    // Classes that call the JEXL 3 methods hooked below.
    private const val JEXL_ENGINE = "org.apache.commons.jexl3.internal.Engine"
    private const val JEXL_TEMPLATE_ENGINE = "org.apache.commons.jexl3.internal.TemplateEngine*"
    private const val JEXL_TEMPLATE_SCRIPT = "org.apache.commons.jexl3.internal.TemplateScript"
    private const val JXLT_ENGINE = "org.apache.commons.jexl3.JxltEngine"
    private const val JEXL_PARSER = "org.apache.commons.jexl3.parser.JexlParser"
    private const val JEXL_GENERATED_PARSER = "org.apache.commons.jexl3.parser.Parser"

    /** The source that JEXL 3 is parsing on the current thread, including the sources it contains. */
    private class JexlParse {
        // The number of nested hooked parse calls that are in progress.
        var depth = 0
        var canaryParsed = false
        var engine: Any? = null
    }

    private val JEXL_PARSE = ThreadLocal.withInitial { JexlParse() }

    init {
        require(EXPRESSION_LANGUAGE_ATTACK.length <= 64) {
            "Expression language exploit must fit in a table of recent compares entry (64 bytes)"
        }
        require(SPRING_EXPRESSION_LANGUAGE_ATTACK.length <= 64) {
            "Expression language exploit must fit in a table of recent compares entry (64 bytes)"
        }
        require(ELPROCESSOR_JEXL_LANGUAGE_ATTACK.length <= 64) {
            "Expression language exploit must fit in a table of recent compares entry (64 bytes)"
        }
        require(OGNL_LANGUAGE_ATTACK.length <= 64) {
            "Expression language exploit must fit in a table of recent compares entry (64 bytes)"
        }
        require(MVEL_ATTACK.length <= 64) {
            "MVEL exploit must fit in a table of recent compares entry (64 bytes)"
        }
        require(JEXL_ATTACKS.all { it.length <= 64 }) {
            "JEXL injection must fit in a table of recent compares entry (64 bytes)"
        }
    }

    @MethodHooks(
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "javax.el.ExpressionFactory",
            targetMethod = "createValueExpression",
        ),
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "javax.el.ExpressionFactory",
            targetMethod = "createMethodExpression",
        ),
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "jakarta.el.ExpressionFactory",
            targetMethod = "createValueExpression",
        ),
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "jakarta.el.ExpressionFactory",
            targetMethod = "createMethodExpression",
        ),
    )
    @JvmStatic
    fun hookElExpressionFactory(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any>,
        hookId: Int,
    ) {
        // The overloads taking a second string argument have either three or four arguments
        if (arguments.size < 3) {
            return
        }
        val expression = arguments[1] as? String ?: return
        Jazzer.guideTowardsContainment(expression, EXPRESSION_LANGUAGE_ATTACK, hookId)
    }

    @MethodHooks(
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "javax.el.ELProcessor",
            targetMethod = "eval",
        ),
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "jakarta.el.ELProcessor",
            targetMethod = "eval",
        ),
    )
    @JvmStatic
    fun hookElProcessor(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any>,
        hookId: Int,
    ) {
        if (arguments.size != 1) {
            return
        }
        val message = arguments[0] as String
        Jazzer.guideTowardsContainment(message, ELPROCESSOR_JEXL_LANGUAGE_ATTACK, hookId)
    }

    // With default configurations the argument to
    // ConstraintValidatorContext.buildConstraintViolationWithTemplate() will be evaluated by an
    // Expression Language interpreter which allows arbitrary code execution if the attacker has
    // control of the method argument.
    //
    // References: CVE-2018-16621
    // https://securitylab.github.com/research/bean-validation-RCE/
    @MethodHooks(
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "javax.validation.ConstraintValidatorContext",
            targetMethod = "buildConstraintViolationWithTemplate",
        ),
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "jakarta.validation.ConstraintValidatorContext",
            targetMethod = "buildConstraintViolationWithTemplate",
        ),
    )
    @JvmStatic
    fun hookBuildConstraintViolationWithTemplate(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any>,
        hookId: Int,
    ) {
        if (arguments.size != 1) {
            return
        }
        val message = arguments[0] as String
        Jazzer.guideTowardsContainment(message, EXPRESSION_LANGUAGE_ATTACK, hookId)
    }

    /**
     * Guides Spring Expression Language (SpEL) parsing towards payloads that execute RCE, enabling discovery of
     * CVE-2022-22963-like bugs where SpEL evaluation is unexpectedly attacker-controlled.
     */
    @MethodHooks(
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "org.springframework.expression.spel.standard.SpelExpressionParser",
            targetMethod = "parseRaw",
        ),
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "org.springframework.expression.common.TemplateAwareExpressionParser",
            targetMethod = "parseExpression",
        ),
    )
    @JvmStatic
    fun hookSpelParseExpression(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any>,
        hookId: Int,
    ) {
        if (arguments.isEmpty()) return
        val expr = arguments[0] as? String ?: return
        Jazzer.guideTowardsContainment(expr, SPRING_EXPRESSION_LANGUAGE_ATTACK, hookId)
    }

    /**
     * Guides JEXL expression parsing towards payloads that execute RCE. Note that `parse` is
     * triggered by vulnerable public methods.
     */
    @MethodHook(
        type = HookType.BEFORE,
        targetClassName = "org.apache.commons.jexl2.JexlEngine",
        targetMethod = "parse",
        additionalClassesToHook = ["org.apache.commons.jexl2.JexlEngine"],
    )
    @JvmStatic
    fun hookJexlParse(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any>,
        hookId: Int,
    ) {
        if (arguments.isEmpty()) return
        val expr = arguments[0] as? CharSequence ?: return
        Jazzer.guideTowardsContainment(expr.toString(), ELPROCESSOR_JEXL_LANGUAGE_ATTACK, hookId)
    }

    /**
     * Tracks the sources that JEXL 3 parses as a whole and reports a finding if one of them parsed
     * successfully and references the canary. Parsing a source can parse further sources, e.g.
     * JEXL 3.6 and later parse interpolated strings while parsing the script that contains them, so
     * the canary only counts once the outermost source has parsed. Unlike before and after hooks,
     * replace hooks also notice when parsing fails.
     */
    @MethodHooks(
        MethodHook(
            type = HookType.REPLACE,
            targetClassName = "org.apache.commons.jexl3.internal.Engine",
            targetMethod = "parse",
            additionalClassesToHook = [JEXL_ENGINE, JEXL_TEMPLATE_ENGINE, JEXL_TEMPLATE_SCRIPT],
        ),
        MethodHook(
            type = HookType.REPLACE,
            targetClassName = "org.apache.commons.jexl3.internal.Engine",
            targetMethod = "jxltParse",
            additionalClassesToHook = [JEXL_ENGINE, JEXL_TEMPLATE_ENGINE, JEXL_TEMPLATE_SCRIPT],
        ),
    )
    @JvmStatic
    fun trackJexlEngineParse(
        method: MethodHandle,
        thisObject: Any?,
        arguments: Array<Any?>,
        hookId: Int,
    ): Any? = trackJexlParse(method, thisObject, arguments, thisObject)

    /**
     * Tracks templates and template expressions as a whole, which consist of several sources that
     * JEXL 3 parses separately.
     */
    @MethodHooks(
        MethodHook(
            type = HookType.REPLACE,
            targetClassName = "org.apache.commons.jexl3.JxltEngine",
            targetMethod = "createTemplate",
            additionalClassesToHook = [JXLT_ENGINE, JEXL_TEMPLATE_ENGINE, JEXL_PARSER],
        ),
        MethodHook(
            type = HookType.REPLACE,
            targetClassName = "org.apache.commons.jexl3.JxltEngine",
            targetMethod = "createExpression",
            additionalClassesToHook = [JXLT_ENGINE, JEXL_TEMPLATE_ENGINE, JEXL_PARSER],
        ),
    )
    @JvmStatic
    fun trackJxltParse(
        method: MethodHandle,
        thisObject: Any?,
        arguments: Array<Any?>,
        hookId: Int,
    ): Any? = trackJexlParse(method, thisObject, arguments, null)

    private fun trackJexlParse(
        method: MethodHandle,
        thisObject: Any?,
        arguments: Array<Any?>,
        engine: Any?,
    ): Any? {
        val parse = JEXL_PARSE.get()
        if (parse.depth == 0) {
            parse.canaryParsed = false
            parse.engine = null
        }
        if (engine != null) {
            parse.engine = engine
        }
        parse.depth++
        val result =
            try {
                // Some of the hooked methods have variable arity, but arguments already contains
                // their arrays of trailing arguments.
                method.asFixedArity().invokeWithArguments(thisObject, *arguments)
            } finally {
                parse.depth--
            }
        if (parse.depth == 0 && parse.canaryParsed) {
            parse.canaryParsed = false
            reportJexlInjection(parse.engine)
        }
        return result
    }

    /**
     * Guides all source that JEXL 3 parses towards a canary variable reference. Unlike the hooks
     * that track parses, these only run if JEXL doesn't find the source in its cache.
     */
    @MethodHooks(
        // JEXL 3.4 and earlier
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "org.apache.commons.jexl3.parser.Parser",
            targetMethod = "parse",
            additionalClassesToHook = [JEXL_ENGINE, JEXL_PARSER],
        ),
        // JEXL 3.5 and later
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "org.apache.commons.jexl3.parser.JexlScriptParser",
            targetMethod = "parse",
            additionalClassesToHook = [JEXL_ENGINE, JEXL_PARSER],
        ),
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "org.apache.commons.jexl3.parser.JexlScriptParser",
            targetMethod = "jxltParse",
            additionalClassesToHook = [JEXL_ENGINE, JEXL_PARSER],
        ),
    )
    @JvmStatic
    fun guideJexlParse(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any?>,
        hookId: Int,
    ) {
        val parse = JEXL_PARSE.get()
        if (parse.depth == 0) {
            // Jazzer can't apply the replace hooks to JEXL 3.0 and 3.1, which are built for Java 6.
            parse.canaryParsed = false
        }
        // libFuzzer only uses the needle, so there's no need to look at the source.
        JEXL_ATTACKS.forEach { Jazzer.guideTowardsContainment("", it, hookId) }
    }

    /**
     * Reports a finding if JEXL 3.0 or 3.1 parsed a source that references the canary. The parser
     * throws on syntax errors, so this only runs for sources that parsed successfully.
     */
    @MethodHook(
        type = HookType.AFTER,
        targetClassName = "org.apache.commons.jexl3.parser.Parser",
        targetMethod = "parse",
        additionalClassesToHook = [JEXL_ENGINE],
    )
    @JvmStatic
    fun checkLegacyJexlParse(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any?>,
        hookId: Int,
        script: Any?,
    ) {
        val parse = JEXL_PARSE.get()
        if (parse.depth == 0 && parse.canaryParsed) {
            parse.canaryParsed = false
            reportJexlInjection(null)
        }
    }

    /**
     * Records when JEXL 3's parser creates a variable reference or property access for the canary,
     * which it only does for identifiers in code, template expressions and interpolated strings.
     */
    @MethodHooks(
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "org.apache.commons.jexl3.parser.ASTIdentifier",
            targetMethod = "setSymbol",
            additionalClassesToHook = [JEXL_GENERATED_PARSER, JEXL_PARSER],
        ),
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "org.apache.commons.jexl3.parser.ASTIdentifierAccess",
            targetMethod = "setIdentifier",
            additionalClassesToHook = [JEXL_GENERATED_PARSER, JEXL_PARSER],
        ),
    )
    @JvmStatic
    fun recordJexlIdentifier(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any?>,
        hookId: Int,
    ) {
        // The name is the last argument of all overloads.
        if (arguments.lastOrNull() == JEXL_CANARY) {
            JEXL_PARSE.get().canaryParsed = true
        }
    }

    private fun reportJexlInjection(engine: Any?) {
        val message = "Expression Language Injection: Insecure user input was parsed as JEXL code.\n"
        if (canCallJavaFromJexl(engine) == false) {
            Jazzer.reportFindingFromHook(
                FuzzerSecurityIssueHigh(
                    message +
                        "The JEXL engine's permissions don't allow calls to arbitrary Java methods, but the code " +
                        "can use everything they allow and the application exposes to it, and exhaust resources.",
                ),
            )
        } else {
            Jazzer.reportFindingFromHook(
                FuzzerSecurityIssueCritical(
                    message +
                        "Unless the JEXL engine's permissions or sandbox restrict access to Java classes, the " +
                        "code can call arbitrary Java methods, e.g. to execute OS commands.",
                ),
            )
        }
    }

    /**
     * Returns whether JEXL code parsed by the given engine can call arbitrary Java methods, or null if
     * that can't be determined. The engine's uberspect resolves all methods and constructors for
     * JEXL code according to the engine's permissions and sandbox.
     */
    private fun canCallJavaFromJexl(engine: Any?): Boolean? {
        if (engine == null) {
            return null
        }
        return try {
            val loader = engine.javaClass.classLoader
            val uberspect =
                Class
                    .forName("org.apache.commons.jexl3.JexlEngine", false, loader)
                    .getMethod("getUberspect")
                    .invoke(engine)
            val uberspectClass =
                Class.forName("org.apache.commons.jexl3.introspection.JexlUberspect", false, loader)
            // Reflection, e.g. ''.getClass().forName('java.lang.Runtime')
            val forName =
                uberspectClass
                    .getMethod("getMethod", Any::class.java, String::class.java, Array<Any>::class.java)
                    .invoke(uberspect, String::class.java, "forName", arrayOf<Any?>("java.lang.Runtime"))
            if (forName != null) {
                return true
            }
            // Starting processes, e.g. new('java.lang.ProcessBuilder', ['true'])
            uberspectClass
                .getMethod("getConstructor", Any::class.java, Array<Any>::class.java)
                .invoke(uberspect, "java.lang.ProcessBuilder", arrayOf<Any?>(arrayOf("true"))) != null
        } catch (e: ReflectiveOperationException) {
            null
        } catch (e: RuntimeException) {
            null
        }
    }

    @MethodHook(
        type = HookType.BEFORE,
        targetClassName = "org.mvel2.MVEL",
        targetMethod = "eval",
    )
    @MethodHook(
        type = HookType.BEFORE,
        targetClassName = "org.mvel2.MVEL",
        targetMethod = "evalToString",
    )
    @MethodHook(
        type = HookType.BEFORE,
        targetClassName = "org.mvel2.MVEL",
        targetMethod = "evalToBoolean",
    )
    @MethodHook(
        type = HookType.BEFORE,
        targetClassName = "org.mvel2.MVEL",
        targetMethod = "compileExpression",
    )
    @MethodHook(
        type = HookType.BEFORE,
        targetClassName = "org.mvel2.MVEL",
        targetMethod = "compileGetExpression",
    )
    @MethodHook(
        type = HookType.BEFORE,
        targetClassName = "org.mvel2.MVEL",
        targetMethod = "compileSetExpression",
    )
    @JvmStatic
    fun mvelEval(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any>,
        hookId: Int,
    ) {
        if (arguments.isEmpty()) return
        val message =
            when (val arg0 = arguments[0]) {
                is String -> arg0
                is CharArray -> String(arg0)
                else -> throw IllegalArgumentException("Unexpected type for arguments[0] in ExpressionLanguageInjection hook")
            }
        Jazzer.guideTowardsContainment(message, MVEL_ATTACK, hookId)
    }

    @MethodHooks(
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "ognl.Ognl",
            targetMethod = "parseExpression",
        ),
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "ognl.Ognl",
            targetMethod = "getValue",
        ),
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "ognl.Ognl",
            targetMethod = "setValue",
        ),
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "ognl.Ognl",
            targetMethod = "isConstant",
        ),
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "ognl.Ognl",
            targetMethod = "isSimpleProperty",
        ),
        MethodHook(
            type = HookType.BEFORE,
            targetClassName = "ognl.Ognl",
            targetMethod = "isSimpleNavigationChain",
        ),
    )
    @JvmStatic
    fun hookParseOgnlExpression(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any>,
        hookId: Int,
    ) {
        if (arguments.isEmpty()) return
        val expr = arguments[0] as? String ?: return
        Jazzer.guideTowardsContainment(expr, OGNL_LANGUAGE_ATTACK, hookId)
    }

    @MethodHook(
        type = HookType.BEFORE,
        targetClassName = "ognl.Ognl",
        targetMethod = "compileExpression",
    )
    @JvmStatic
    fun hookCompileOgnlExpression(
        method: MethodHandle?,
        thisObject: Any?,
        arguments: Array<Any>,
        hookId: Int,
    ) {
        if (arguments.size != 3) return
        val expr = arguments[2] as? String ?: return
        Jazzer.guideTowardsContainment(expr, OGNL_LANGUAGE_ATTACK, hookId)
    }
}
