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

package com.example;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import java.sql.CallableStatement;
import java.sql.Connection;
import java.sql.SQLException;
import org.h2.jdbcx.JdbcDataSource;

public class SqlInjectionCallableStatement {
  private static Connection conn;

  public static void fuzzerInitialize() throws SQLException {
    JdbcDataSource ds = new JdbcDataSource();
    ds.setURL("jdbc:h2:mem:callable");
    conn = ds.getConnection();
  }

  public static void fuzzerTestOneInput(FuzzedDataProvider data) {
    // H2's built-in UPPER function stands in for a stored procedure.
    try (CallableStatement stmt =
        conn.prepareCall("{call UPPER('" + data.consumeRemainingAsString() + "')}")) {
      stmt.execute();
    } catch (SQLException ignored) {
      // Swallowed so that only the sanitizer can report the injection.
    }
  }
}
