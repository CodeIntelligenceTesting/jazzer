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

import static java.util.Collections.synchronizedMap;
import static java.util.Collections.unmodifiableSet;
import static java.util.stream.Collectors.toSet;

import com.code_intelligence.jazzer.api.FuzzerSecurityIssueHigh;
import com.code_intelligence.jazzer.api.HookType;
import com.code_intelligence.jazzer.api.Jazzer;
import com.code_intelligence.jazzer.api.MethodHook;
import java.lang.invoke.MethodHandle;
import java.util.Arrays;
import java.util.Map;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import net.sf.jsqlparser.JSQLParserException;
import net.sf.jsqlparser.parser.CCJSqlParserUtil;

/**
 * Detects SQL injections.
 *
 * <p>Untrusted input has to be escaped in such a way that queries remain valid otherwise an
 * injection could be possible. This sanitizer guides the fuzzer to inject insecure characters. If
 * an exception is raised during execution the fuzzer was able to inject an invalid pattern,
 * otherwise all input was escaped correctly.
 *
 * <p>Two types of methods are hooked:
 *
 * <ol>
 *   <li>Methods that take an SQL query as the first argument (e.g. {@link
 *       java.sql.Statement#execute}, {@link java.sql.Statement#addBatch(String)}, {@link
 *       java.sql.Connection#prepareStatement} or {@link java.sql.Connection#prepareCall}).
 *   <li>Methods that don't take any arguments and execute previously provided SQL (e.g. {@link
 *       java.sql.PreparedStatement#execute} or {@link java.sql.Statement#executeBatch}).
 * </ol>
 *
 * For 1. we validate the syntax of the query using <a
 * href="https://github.com/JSQLParser/JSqlParser">jsqlparser</a> and if both the syntax is invalid
 * and the query execution throws an exception we report an SQL injection. Since we can't reliably
 * validate SQL queries in arbitrary dialects this hook is expected to produce some amount of false
 * positives. JDBC call escapes such as {@code {call p(?)}} are validated as plain {@code CALL}
 * statements, since jsqlparser can't parse them. For 2. we use the query the statement was prepared
 * with or the SQL added to its batch, since some drivers only report syntax errors on execution.
 */
@SuppressWarnings("unused")
public class SqlInjection {
  // Characters that should be escaped in user input.
  // See https://dev.mysql.com/doc/refman/8.0/en/string-literals.html
  private static final String CHARACTERS_TO_ESCAPE = "'\"\b\n\r\t\\%_";

  private static final Set<String> SQL_SYNTAX_ERROR_EXCEPTIONS =
      unmodifiableSet(
          Stream.of(
                  "java.sql.SQLException",
                  "java.sql.SQLNonTransientException",
                  "java.sql.SQLSyntaxErrorException",
                  "org.h2.jdbc.JdbcSQLSyntaxErrorException",
                  "org.h2.jdbc.JdbcSQLFeatureNotSupportedException",
                  "org.h2.jdbc.JdbcBatchUpdateException",
                  "java.sql.BatchUpdateException",
                  "org.postgresql.util.PSQLException")
              .collect(toSet()));

  // Prepared statements whose SQL failed to parse; valid SQL never leads to a finding.
  private static final Map<Object, String> PREPARED_SQL = synchronizedMap(new WeakHashMap<>());
  // Statements with batched SQL that failed to parse, until the batch is executed or cleared.
  private static final Map<Object, String> BATCH_SQL = synchronizedMap(new WeakHashMap<>());

  @MethodHook(
      type = HookType.REPLACE,
      targetClassName = "jakarta.persistence.EntityManager",
      targetMethod = "createNativeQuery")
  @MethodHook(
      type = HookType.REPLACE,
      targetClassName = "java.sql.Statement",
      targetMethod = "execute")
  @MethodHook(
      type = HookType.REPLACE,
      targetClassName = "java.sql.Statement",
      targetMethod = "executeLargeUpdate")
  @MethodHook(
      type = HookType.REPLACE,
      targetClassName = "java.sql.Statement",
      targetMethod = "executeQuery")
  @MethodHook(
      type = HookType.REPLACE,
      targetClassName = "java.sql.Statement",
      targetMethod = "executeUpdate")
  @MethodHook(
      type = HookType.REPLACE,
      targetClassName = "javax.persistence.EntityManager",
      targetMethod = "createNativeQuery")
  public static Object checkSqlExecute(
      MethodHandle method, Object thisObject, Object[] arguments, int hookId) throws Throwable {
    String invalidQuery =
        arguments.length == 0 ? PREPARED_SQL.get(thisObject) : checkQuery(arguments[0], hookId);
    return invokeAndReport(method, thisObject, arguments, invalidQuery);
  }

  @MethodHook(
      type = HookType.REPLACE,
      targetClassName = "java.sql.Connection",
      targetMethod = "prepareCall")
  @MethodHook(
      type = HookType.REPLACE,
      targetClassName = "java.sql.Connection",
      targetMethod = "prepareStatement")
  public static Object checkSqlPrepare(
      MethodHandle method, Object thisObject, Object[] arguments, int hookId) throws Throwable {
    String invalidQuery = checkQuery(arguments[0], hookId);
    Object statement = invokeAndReport(method, thisObject, arguments, invalidQuery);
    if (invalidQuery != null && statement != null) {
      PREPARED_SQL.put(statement, invalidQuery);
    }
    return statement;
  }

  @MethodHook(
      type = HookType.REPLACE,
      targetClassName = "java.sql.Statement",
      targetMethod = "addBatch",
      targetMethodDescriptor = "(Ljava/lang/String;)V")
  public static void checkSqlAddBatch(
      MethodHandle method, Object thisObject, Object[] arguments, int hookId) throws Throwable {
    String invalidQuery = checkQuery(arguments[0], hookId);
    if (invalidQuery != null) {
      BATCH_SQL.put(thisObject, invalidQuery);
    }
    invokeAndReport(method, thisObject, arguments, invalidQuery);
  }

  @MethodHook(
      type = HookType.REPLACE,
      targetClassName = "java.sql.Statement",
      targetMethod = "executeBatch")
  @MethodHook(
      type = HookType.REPLACE,
      targetClassName = "java.sql.Statement",
      targetMethod = "executeLargeBatch")
  public static Object checkSqlExecuteBatch(
      MethodHandle method, Object thisObject, Object[] arguments, int hookId) throws Throwable {
    String invalidQuery = BATCH_SQL.remove(thisObject);
    if (invalidQuery == null) {
      invalidQuery = PREPARED_SQL.get(thisObject);
    }
    return invokeAndReport(method, thisObject, arguments, invalidQuery);
  }

  @MethodHook(
      type = HookType.BEFORE,
      targetClassName = "java.sql.Statement",
      targetMethod = "clearBatch")
  public static void forgetBatch(
      MethodHandle method, Object thisObject, Object[] arguments, int hookId) {
    BATCH_SQL.remove(thisObject);
  }

  // JDBC call escape syntax: "{call p(?)}" or "{? = call f(?)}".
  private static final Pattern JDBC_CALL_ESCAPE =
      Pattern.compile(
          "^\\s*\\{\\s*(?:\\?\\s*=\\s*)?call\\s+(.*)}\\s*$",
          Pattern.CASE_INSENSITIVE | Pattern.DOTALL);

  // Returns the query if it is not valid SQL, otherwise null.
  private static String checkQuery(Object query, int hookId) {
    if (!(query instanceof String)) {
      return null;
    }
    String sql = (String) query;
    Jazzer.guideTowardsContainment(sql, CHARACTERS_TO_ESCAPE, hookId);
    return isValidSql(withoutJdbcCallEscape(sql)) ? null : sql;
  }

  private static String withoutJdbcCallEscape(String sql) {
    Matcher matcher = JDBC_CALL_ESCAPE.matcher(sql);
    return matcher.matches() ? "CALL " + matcher.group(1) : sql;
  }

  private static Object invokeAndReport(
      MethodHandle method, Object thisObject, Object[] arguments, String invalidQuery)
      throws Throwable {
    try {
      return method.invokeWithArguments(
          Stream.concat(Stream.of(thisObject), Arrays.stream(arguments)).toArray());
    } catch (Throwable throwable) {
      // If we already validated the query string and know it's correct,
      // The exception is likely thrown by a non-existent table or something
      // that we don't want to report.
      if (invalidQuery != null
          && SQL_SYNTAX_ERROR_EXCEPTIONS.contains(throwable.getClass().getName())) {
        Jazzer.reportFindingFromHook(
            new FuzzerSecurityIssueHigh(
                String.format("SQL Injection%nInjected query: %s%n", invalidQuery)));
      }
      throw throwable;
    }
  }

  private static boolean isValidSql(String sql) {
    try {
      CCJSqlParserUtil.parseStatements(sql);
      return true;
    } catch (JSQLParserException e) {
      return false;
    } catch (Throwable t) {
      // Catch any unexpected exceptions so that we don't disturb the
      // instrumented application.
      t.printStackTrace();
      return true;
    }
  }
}
