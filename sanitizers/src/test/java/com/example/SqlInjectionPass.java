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
import java.sql.PreparedStatement;
import java.sql.SQLException;
import org.h2.jdbcx.JdbcDataSource;

// Correct use of bound parameters must not be reported.
public class SqlInjectionPass {
  private static Connection conn;

  public static void fuzzerInitialize() throws SQLException {
    JdbcDataSource ds = new JdbcDataSource();
    ds.setURL("jdbc:h2:mem:pass");
    conn = ds.getConnection();
    conn.createStatement().execute("CREATE TABLE pet (name VARCHAR(50))");
  }

  public static void fuzzerTestOneInput(FuzzedDataProvider data) throws SQLException {
    // Fits into VARCHAR(50), so any SQLException would be a real bug.
    String first = data.consumeString(50);
    String second = data.consumeString(50);

    try (PreparedStatement stmt = conn.prepareStatement("INSERT INTO pet (name) VALUES (?)")) {
      stmt.setString(1, first);
      stmt.addBatch();
      stmt.setString(1, second);
      stmt.addBatch();
      stmt.executeBatch();
    }
    try (PreparedStatement stmt = conn.prepareStatement("SELECT 1 FROM pet WHERE name = ?")) {
      stmt.setString(1, first);
      stmt.executeQuery();
    }
    try (CallableStatement stmt = conn.prepareCall("{call UPPER(?)}")) {
      stmt.setString(1, second);
      stmt.execute();
    }
  }
}
