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
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import org.h2.jdbcx.JdbcDataSource;

public class SqlInjectionBatch {
  private static Connection conn;

  public static void fuzzerInitialize() throws SQLException {
    JdbcDataSource ds = new JdbcDataSource();
    ds.setURL("jdbc:h2:mem:batch");
    conn = ds.getConnection();
    conn.createStatement().execute("CREATE TABLE pet (name VARCHAR(50))");
  }

  public static void fuzzerTestOneInput(FuzzedDataProvider data) {
    try (Statement stmt = conn.createStatement()) {
      stmt.addBatch("INSERT INTO pet (name) VALUES ('" + data.consumeString(20) + "')");
      stmt.addBatch("INSERT INTO pet (name) VALUES ('" + data.consumeRemainingAsString() + "')");
      stmt.executeBatch();
    } catch (SQLException ignored) {
      // Swallowed so that only the sanitizer can report the injection.
    }
  }
}
