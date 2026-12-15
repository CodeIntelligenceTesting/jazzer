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
import org.apache.commons.jexl3.JexlBuilder;
import org.apache.commons.jexl3.JexlEngine;
import org.apache.commons.jexl3.MapContext;

/**
 * Escapes backslashes, single quotes and line terminators in fuzzer data before concatenating it
 * into a single-quoted string literal and a quoted property name of scripts parsed by JEXL, so that
 * JEXL never parses the data as code.
 */
public class Jexl3EscapedString {
  private static final JexlEngine jexl = new JexlBuilder().create();

  public static void fuzzerTestOneInput(FuzzedDataProvider data) {
    String value =
        data.consumeRemainingAsString()
            .replace("\\", "\\\\")
            .replace("'", "\\'")
            .replace("\n", "\\n")
            .replace("\r", "\\r")
            .replace("\u2028", "\\u2028")
            .replace("\u2029", "\\u2029");
    jexl.createScript("var greeting = 'Hello " + value + "'; greeting").execute(new MapContext());
    jexl.createScript("user.'" + value + "'");
  }
}
