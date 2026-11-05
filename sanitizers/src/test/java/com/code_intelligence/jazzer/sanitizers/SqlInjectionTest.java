/*
 * Copyright 2026 Code Intelligence GmbH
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

import static com.google.common.truth.Truth.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.code_intelligence.jazzer.api.FuzzerSecurityIssueHigh;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.sql.SQLSyntaxErrorException;
import org.junit.jupiter.api.Test;

// Simulates a driver that only reports syntax errors once a prepared statement is executed.
public class SqlInjectionTest {
  private static final MethodHandle PREPARE =
      handle("prepare", MethodType.methodType(Object.class, Object.class, String.class));
  private static final MethodHandle EXECUTE =
      handle("execute", MethodType.methodType(Object.class, Object.class));

  private static Object prepare(Object connection, String sql) {
    return new Object();
  }

  private static Object execute(Object statement) throws SQLSyntaxErrorException {
    throw new SQLSyntaxErrorException("syntax error");
  }

  private static MethodHandle handle(String name, MethodType type) {
    try {
      return MethodHandles.lookup().findStatic(SqlInjectionTest.class, name, type);
    } catch (ReflectiveOperationException e) {
      throw new IllegalStateException(e);
    }
  }

  @Test
  void reportsInvalidPreparedSqlOnExecute() throws Throwable {
    String sql = "SELECT id FROM users WHERE name = '''";
    Object statement = SqlInjection.checkSqlPrepare(PREPARE, new Object(), new Object[] {sql}, 0);

    FuzzerSecurityIssueHigh finding =
        assertThrows(
            FuzzerSecurityIssueHigh.class,
            () -> SqlInjection.checkSqlExecute(EXECUTE, statement, new Object[0], 0));
    assertThat(finding).hasMessageThat().contains(sql);
  }

  @Test
  void rethrowsExecuteErrorForValidPreparedSql() throws Throwable {
    Object statement =
        SqlInjection.checkSqlPrepare(
            PREPARE, new Object(), new Object[] {"SELECT id FROM users WHERE name = ?"}, 0);

    assertThrows(
        SQLSyntaxErrorException.class,
        () -> SqlInjection.checkSqlExecute(EXECUTE, statement, new Object[0], 0));
  }

  @Test
  void rethrowsExecuteErrorForUntrackedStatement() {
    assertThrows(
        SQLSyntaxErrorException.class,
        () -> SqlInjection.checkSqlExecute(EXECUTE, new Object(), new Object[0], 0));
  }

  @Test
  void rethrowsExecuteErrorForValidJdbcCallEscape() throws Throwable {
    Object statement =
        SqlInjection.checkSqlPrepare(PREPARE, new Object(), new Object[] {"{call get_user(?)}"}, 0);

    assertThrows(
        SQLSyntaxErrorException.class,
        () -> SqlInjection.checkSqlExecute(EXECUTE, statement, new Object[0], 0));
  }

  @Test
  void reportsInjectionInsideJdbcCallEscape() throws Throwable {
    String sql = "{call get_user(''')}";
    Object statement = SqlInjection.checkSqlPrepare(PREPARE, new Object(), new Object[] {sql}, 0);

    FuzzerSecurityIssueHigh finding =
        assertThrows(
            FuzzerSecurityIssueHigh.class,
            () -> SqlInjection.checkSqlExecute(EXECUTE, statement, new Object[0], 0));
    assertThat(finding).hasMessageThat().contains(sql);
  }
}
