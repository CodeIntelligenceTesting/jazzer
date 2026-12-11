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

package com.code_intelligence.jazzer.sanitizers;

import com.code_intelligence.jazzer.api.FuzzerSecurityIssueCritical;
import com.code_intelligence.jazzer.api.FuzzerSecurityIssueHigh;
import com.code_intelligence.jazzer.api.HookType;
import com.code_intelligence.jazzer.api.Jazzer;
import com.code_intelligence.jazzer.api.MethodHook;
import java.io.IOException;
import java.io.Reader;
import java.io.StringReader;
import java.lang.invoke.MethodHandle;
import java.lang.reflect.InvocationTargetException;
import java.util.Arrays;
import java.util.stream.Stream;

/**
 * Detects Script Engine injections.
 *
 * <p>The hooks in this class attempt to detect user input flowing into {@link
 * javax.script.ScriptEngine#eval(String)}, {@link javax.script.Compilable#compile(String)} and the
 * like that might lead to remote code executions depending on the scripting engine's capabilities.
 * Before JDK 15, the Nashorn Engine was registered by default with ScriptEngineManager under
 * several aliases, including "js". Nashorn allows access to JVM classes, for example {@link
 * java.lang.Runtime} allowing the execution of arbitrary OS commands. Several other scripting
 * engines can be embedded to the JVM (they must follow the <a
 * href="https://www.jcp.org/en/jsr/detail?id=223">JSR-223 </a> specification).
 *
 * <p>Groovy code is additionally detected regardless of the API it is compiled with, e.g.
 * GroovyShell, GroovyClassLoader, Eval, ConfigSlurper, the JSR-223 engine or the template engines:
 * All source that Groovy parses is guided towards a reference to a canary variable and a finding is
 * reported when Groovy's parser creates that reference. This also covers code that is only compiled
 * and never run, as compiling Groovy code can already execute it, e.g. via {@code @ASTTest}.
 *
 * <p>BeanShell code is detected in the same way regardless of the API it is evaluated with, e.g.
 * Interpreter, the JSR-223 and BSF engines or BshServlet: All source that BeanShell parses is
 * guided towards a reference to a canary variable and a finding is reported when BeanShell's lexer
 * reads the canary as an identifier in a statement that parses.
 *
 * <p>JavaScript code run by GraalJS is detected in the same way regardless of the API it is
 * evaluated with, e.g. the Polyglot API, the JSR-223 engine or {@code eval} in JavaScript itself:
 * All source that GraalJS parses is guided towards a reference to a canary variable and a finding
 * is reported when GraalJS's parser successfully parses a source that references it. As GraalJS
 * doesn't allow calls to Java methods by default, the finding is only critical if the embedder
 * enabled host access.
 */
@SuppressWarnings("unused")
public final class ScriptEngineInjection {
  private static final String PAYLOAD = "\"jaz\"+\"zer\"";

  private static final String GROOVY_CANARY = "jazzerGroovy";

  // Groovy only parses the canary as a variable reference if it lands in code, an interpolated
  // string or a template expression, so most entries break out of other contexts. Each entry must
  // fit into an entry of libFuzzer's table of recent compares (64 bytes).
  private static final String[] GROOVY_ATTACKS = {
    // Code; survives input filters that only allow identifier characters
    GROOVY_CANARY,
    // Code, interpolated (double-quoted and slashy) strings and template text
    "${" + GROOVY_CANARY + "}",
    // Single-quoted strings
    "'+${" + GROOVY_CANARY + "}+'",
    // Triple-single-quoted strings
    "'''+${" + GROOVY_CANARY + "}+'''",
    // Line comments
    "\n${" + GROOVY_CANARY + "}\n",
    // Block comments
    "*/${" + GROOVY_CANARY + "};/*",
  };

  private static final String BEANSHELL_CANARY = "jazzerBsh";

  // BeanShell has no string interpolation, so all but the first entry break out of string literals
  // or comments. Each entry must fit into an entry of libFuzzer's table of recent compares (64
  // bytes).
  private static final String[] BEANSHELL_ATTACKS = {
    // Code; survives input filters that only allow identifier characters
    BEANSHELL_CANARY,
    // Double-quoted strings
    "\"+" + BEANSHELL_CANARY + "+\"",
    // Single-quoted strings (BeanShell 3)
    "'+" + BEANSHELL_CANARY + "+'",
    // Triple-quoted strings (BeanShell 3)
    "\"\"\"+" + BEANSHELL_CANARY + "+\"\"\"",
    // Line and hash-bang comments; BeanShell has no automatic semicolon insertion
    "\n" + BEANSHELL_CANARY + ";\n",
    // Block comments
    "*/" + BEANSHELL_CANARY + ";/*",
  };

  // Whether BeanShell's lexer read the canary as an identifier in the statement being parsed.
  private static final ThreadLocal<Boolean> BEANSHELL_CANARY_LEXED =
      ThreadLocal.withInitial(() -> false);

  private static final String GRAALJS_CANARY = "jazzerJs";

  // JavaScript only parses the canary as an identifier if it lands in code or a template literal
  // substitution, so most entries break out of other contexts. Each entry must fit into an entry of
  // libFuzzer's table of recent compares (64 bytes).
  private static final String[] GRAALJS_ATTACKS = {
    // Code; survives input filters that only allow identifier characters
    GRAALJS_CANARY,
    // Single-quoted strings
    "'+" + GRAALJS_CANARY + "+'",
    // Double-quoted strings
    "\"+" + GRAALJS_CANARY + "+\"",
    // Template literals
    "${" + GRAALJS_CANARY + "}",
    // Line comments; automatic semicolon insertion ends the statement
    "\n" + GRAALJS_CANARY + "\n",
    // Block comments
    "*/" + GRAALJS_CANARY + ";/*",
    // Regular expression literals
    "/+" + GRAALJS_CANARY + "+/",
  };

  // Whether GraalJS's parser created an identifier for the canary in the source being parsed.
  private static final ThreadLocal<Boolean> GRAALJS_CANARY_PARSED =
      ThreadLocal.withInitial(() -> false);

  /**
   * String variants of eval and compile can be intercepted by before hooks, as the script content
   * can directly be checked for the presence of the payload.
   */
  @MethodHook(
      type = HookType.BEFORE,
      targetClassName = "javax.script.ScriptEngine",
      targetMethod = "eval",
      targetMethodDescriptor = "(Ljava/lang/String;)Ljava/lang/Object;")
  @MethodHook(
      type = HookType.BEFORE,
      targetClassName = "javax.script.ScriptEngine",
      targetMethod = "eval",
      targetMethodDescriptor = "(Ljava/lang/String;Ljavax/script/ScriptContext;)Ljava/lang/Object;")
  @MethodHook(
      type = HookType.BEFORE,
      targetClassName = "javax.script.ScriptEngine",
      targetMethod = "eval",
      targetMethodDescriptor = "(Ljava/lang/String;Ljavax/script/Bindings;)Ljava/lang/Object;")
  @MethodHook(
      type = HookType.BEFORE,
      targetClassName = "javax.script.Compilable",
      targetMethod = "compile",
      targetMethodDescriptor = "(Ljava/lang/String;)Ljavax/script/CompiledScript;")
  public static void checkScriptEngineExecuteString(
      MethodHandle method, Object thisObject, Object[] arguments, int hookId) {
    checkScriptContent((String) arguments[0], hookId);
  }

  /**
   * Reader variants of eval and compile must be intercepted by replace hooks, as their contents are
   * converted to strings, for the payload check, and back to readers for the actual method
   * invocation.
   */
  @MethodHook(
      type = HookType.REPLACE,
      targetClassName = "javax.script.ScriptEngine",
      targetMethod = "eval",
      targetMethodDescriptor = "(Ljava/io/Reader;)Ljava/lang/Object;")
  @MethodHook(
      type = HookType.REPLACE,
      targetClassName = "javax.script.ScriptEngine",
      targetMethod = "eval",
      targetMethodDescriptor = "(Ljava/io/Reader;Ljavax/script/ScriptContext;)Ljava/lang/Object;")
  @MethodHook(
      type = HookType.REPLACE,
      targetClassName = "javax.script.ScriptEngine",
      targetMethod = "eval",
      targetMethodDescriptor = "(Ljava/io/Reader;Ljavax/script/Bindings;)Ljava/lang/Object;")
  @MethodHook(
      type = HookType.REPLACE,
      targetClassName = "javax.script.Compilable",
      targetMethod = "compile",
      targetMethodDescriptor = "(Ljava/io/Reader;)Ljavax/script/CompiledScript;")
  public static Object checkScriptEngineExecute(
      MethodHandle method, Object thisObject, Object[] arguments, int hookId) throws Throwable {
    if (arguments[0] != null) {
      String content = readAll((Reader) arguments[0]);
      checkScriptContent(content, hookId);
      arguments[0] = new StringReader(content);
    }
    return method.invokeWithArguments(
        Stream.concat(Stream.of(thisObject), Arrays.stream(arguments)).toArray());
  }

  /**
   * Guides all source that Groovy parses towards a canary variable reference. Every script, class
   * and template that Groovy compiles is parsed by {@code SourceUnit.parse}, which passes it to the
   * parser plugin of the respective Groovy version.
   */
  @MethodHook(
      type = HookType.BEFORE,
      targetClassName = "org.codehaus.groovy.control.ParserPlugin",
      targetMethod = "parseCST",
      additionalClassesToHook = {"org.codehaus.groovy.control.SourceUnit"})
  public static void guideGroovyParse(
      MethodHandle method, Object thisObject, Object[] arguments, int hookId) {
    // libFuzzer only uses the needle, so there's no need to peek at the Reader.
    for (String attack : GROOVY_ATTACKS) {
      Jazzer.guideTowardsContainment("", attack, hookId);
    }
  }

  /**
   * Reports a finding when Groovy's parser creates a reference to the canary variable, which only
   * happens if fuzzer-controlled data was parsed as Groovy code rather than, e.g., as part of a
   * string literal or comment.
   */
  @MethodHook(
      type = HookType.BEFORE,
      targetClassName = "org.codehaus.groovy.ast.expr.VariableExpression",
      targetMethod = "<init>",
      additionalClassesToHook = {
        // Groovy 3 and later
        "org.apache.groovy.parser.antlr4.AstBuilder",
        // Groovy 2 and the legacy parser of Groovy 3
        "org.codehaus.groovy.antlr.AntlrParserPlugin",
      })
  public static void checkGroovyVariableExpression(
      MethodHandle method, Object thisObject, Object[] arguments, int hookId) {
    if (arguments.length > 0 && GROOVY_CANARY.equals(arguments[0])) {
      Jazzer.reportFindingFromHook(
          new FuzzerSecurityIssueCritical(
              "Script Engine Injection: Insecure user input was parsed as Groovy code.\n"
                  + "Groovy code can execute arbitrary OS commands, even if it is only compiled"
                  + " (e.g. via @ASTTest)."));
    }
  }

  /**
   * Guides all source that BeanShell evaluates towards a canary variable reference. Every API that
   * evaluates BeanShell code, e.g. {@code Interpreter.eval}, {@code Interpreter.source}, the
   * JSR-223 and BSF engines or {@code BshServlet}, parses it with a {@code Parser} created by an
   * {@code Interpreter}.
   */
  @MethodHook(
      type = HookType.BEFORE,
      targetClassName = "bsh.Parser",
      targetMethod = "<init>",
      additionalClassesToHook = {"bsh.Interpreter"})
  public static void guideBeanShellParse(
      MethodHandle method, Object thisObject, Object[] arguments, int hookId) {
    // libFuzzer only uses the needle, so there's no need to peek at the Reader.
    for (String attack : BEANSHELL_ATTACKS) {
      Jazzer.guideTowardsContainment("", attack, hookId);
    }
  }

  /**
   * Records when BeanShell's lexer reads the canary as an identifier, which only happens if
   * fuzzer-controlled data was parsed as BeanShell code: The images of string literals and comments
   * include their delimiters.
   *
   * <p>BeanShell's releases are built for Java 5 or lower, for which Jazzer can only apply before
   * and after hooks.
   */
  @MethodHook(
      type = HookType.AFTER,
      targetClassName = "bsh.JavaCharStream",
      targetMethod = "GetImage",
      additionalClassesToHook = {"bsh.ParserTokenManager"})
  public static void recordBeanShellToken(
      MethodHandle method, Object thisObject, Object[] arguments, int hookId, Object image) {
    if (BEANSHELL_CANARY.equals(image)) {
      BEANSHELL_CANARY_LEXED.set(true);
    }
  }

  /**
   * BeanShell parses and evaluates one statement at a time, so a canary that was lexed for a
   * statement that failed to parse is forgotten when the next statement is parsed.
   */
  @MethodHook(
      type = HookType.BEFORE,
      targetClassName = "bsh.Parser",
      targetMethod = "Line",
      additionalClassesToHook = {"bsh.Interpreter"})
  public static void resetBeanShellStatement(
      MethodHandle method, Object thisObject, Object[] arguments, int hookId) {
    BEANSHELL_CANARY_LEXED.set(false);
  }

  /**
   * Reports a finding when a statement in which BeanShell's lexer read the canary parsed
   * successfully, before BeanShell evaluates it. As the parser may look ahead at the first token of
   * the next statement, a canary at its start is attributed to the current statement.
   */
  @MethodHook(
      type = HookType.AFTER,
      targetClassName = "bsh.Parser",
      targetMethod = "Line",
      additionalClassesToHook = {"bsh.Interpreter"})
  public static void checkBeanShellStatement(
      MethodHandle method, Object thisObject, Object[] arguments, int hookId, Object isEof) {
    if (BEANSHELL_CANARY_LEXED.get()) {
      BEANSHELL_CANARY_LEXED.set(false);
      Jazzer.reportFindingFromHook(
          new FuzzerSecurityIssueCritical(
              "Script Engine Injection: Insecure user input was parsed as BeanShell code.\n"
                  + "BeanShell code can call arbitrary Java methods, e.g. to execute OS"
                  + " commands."));
    }
  }

  /**
   * Guides all source that GraalJS parses towards a canary variable reference. Every script,
   * module, {@code eval} argument and {@code Function} body is parsed by {@code
   * GraalJSParserHelper.parseSource}, regardless of whether it is evaluated via the Polyglot API,
   * the JSR-223 engine or JavaScript itself.
   */
  @MethodHook(
      type = HookType.BEFORE,
      targetClassName = "com.oracle.truffle.js.parser.GraalJSParserHelper",
      targetMethod = "parseSource",
      additionalClassesToHook = {"com.oracle.truffle.js.parser.GraalJSParserHelper"})
  public static void guideGraalJsParse(
      MethodHandle method, Object thisObject, Object[] arguments, int hookId) {
    // The after hook doesn't run for sources that fail to parse.
    GRAALJS_CANARY_PARSED.set(false);
    // libFuzzer only uses the needle, so there's no need to look at the source.
    for (String attack : GRAALJS_ATTACKS) {
      Jazzer.guideTowardsContainment("", attack, hookId);
    }
  }

  /**
   * Records when GraalJS's parser creates an identifier for the canary, which it only does for
   * identifiers in code and not for the contents of string literals, template literal text, regular
   * expressions or comments.
   */
  @MethodHook(
      type = HookType.BEFORE,
      targetClassName = "com.oracle.js.parser.ir.IdentNode",
      targetMethod = "<init>",
      additionalClassesToHook = {
        "com.oracle.js.parser.AbstractParser",
        "com.oracle.js.parser.Parser",
      })
  public static void recordGraalJsIdentifier(
      MethodHandle method, Object thisObject, Object[] arguments, int hookId) {
    // The name is a String before GraalJS 23.1 and a TruffleString since then.
    if (arguments.length == 3 && GRAALJS_CANARY.equals(String.valueOf(arguments[2]))) {
      GRAALJS_CANARY_PARSED.set(true);
    }
  }

  /**
   * Reports a finding when GraalJS parsed a source that references the canary. GraalJS's parser
   * recovers from syntax errors, but {@code parseSource} throws on them, so this hook only runs for
   * sources that parsed successfully.
   */
  @MethodHook(
      type = HookType.AFTER,
      targetClassName = "com.oracle.truffle.js.parser.GraalJSParserHelper",
      targetMethod = "parseSource",
      additionalClassesToHook = {"com.oracle.truffle.js.parser.GraalJSParserHelper"})
  public static void checkGraalJsParse(
      MethodHandle method, Object thisObject, Object[] arguments, int hookId, Object functionNode) {
    if (!GRAALJS_CANARY_PARSED.get()) {
      return;
    }
    GRAALJS_CANARY_PARSED.set(false);
    String message =
        "Script Engine Injection: Insecure user input was parsed as JavaScript code.\n";
    if (Boolean.FALSE.equals(canCallJavaFromGraalJs(arguments[0]))) {
      Jazzer.reportFindingFromHook(
          new FuzzerSecurityIssueHigh(
              message
                  + "The GraalJS context doesn't allow calls to arbitrary Java methods, but the"
                  + " code can use everything the embedder exposes to it and exhaust resources."));
    } else {
      Jazzer.reportFindingFromHook(
          new FuzzerSecurityIssueCritical(
              message
                  + "Unless the GraalJS context restricts host access, the code can call arbitrary"
                  + " Java methods, e.g. to execute OS commands."));
    }
  }

  /**
   * Returns whether JavaScript code in the GraalJS context that is currently parsing can call
   * arbitrary Java methods, or null if that can't be determined. This requires both looking up host
   * classes and accessing their public members, neither of which GraalJS allows by default.
   */
  private static Boolean canCallJavaFromGraalJs(Object jsContext) {
    try {
      ClassLoader loader = jsContext.getClass().getClassLoader();
      Class<?> nodeClass = Class.forName("com.oracle.truffle.api.nodes.Node", false, loader);
      Class<?> realmClass = Class.forName("com.oracle.truffle.js.runtime.JSRealm", false, loader);
      Object realm = realmClass.getMethod("get", nodeClass).invoke(null, (Object) null);
      Object env = realmClass.getMethod("getEnv").invoke(realm);
      Class<?> envClass =
          Class.forName("com.oracle.truffle.api.TruffleLanguage$Env", false, loader);
      if (!(Boolean) envClass.getMethod("isHostLookupAllowed").invoke(env)) {
        return false;
      }
      Object runtimeClass;
      try {
        runtimeClass =
            envClass.getMethod("lookupHostSymbol", String.class).invoke(env, "java.lang.Runtime");
      } catch (InvocationTargetException e) {
        // The context only allows looking up specific classes.
        return false;
      }
      if (runtimeClass == null) {
        return false;
      }
      Class<?> interopClass =
          Class.forName("com.oracle.truffle.api.interop.InteropLibrary", false, loader);
      Object interop = interopClass.getMethod("getUncached").invoke(null);
      // Static methods of host classes are only invocable if host access covers public members.
      return (Boolean)
          interopClass
              .getMethod("isMemberInvocable", Object.class, String.class)
              .invoke(interop, runtimeClass, "getRuntime");
    } catch (ReflectiveOperationException | RuntimeException e) {
      return null;
    }
  }

  private static void checkScriptContent(String content, int hookId) {
    if (content != null) {
      if (content.contains(PAYLOAD)) {
        Jazzer.reportFindingFromHook(
            new FuzzerSecurityIssueCritical(
                "Script Engine Injection: Insecure user input was used in script engine"
                    + " invocation.\n"
                    + "Depending on the script engine's capabilities this could lead to sandbox"
                    + " escape and remote code execution."));
      } else {
        Jazzer.guideTowardsContainment(content, PAYLOAD, hookId);
      }
    }
  }

  private static String readAll(Reader reader) throws IOException {
    StringBuilder content = new StringBuilder();
    char[] buffer = new char[4096];
    int numChars;
    while ((numChars = reader.read(buffer)) >= 0) {
      content.append(buffer, 0, numChars);
    }
    return content.toString();
  }
}
