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

import bsh.EvalError;
import bsh.Interpreter;
import com.code_intelligence.jazzer.api.FuzzedDataProvider;

/**
 * Escapes backslashes and double quotes in fuzzer data before concatenating it into a double-quoted
 * string literal of a BeanShell script, so that BeanShell never parses the data as code. Escaping
 * backslashes also keeps BeanShell from decoding Unicode escapes, which it does before lexing.
 */
public class BeanShellEscapedString {
  public static void fuzzerTestOneInput(FuzzedDataProvider data) {
    String value = data.consumeRemainingAsString().replace("\\", "\\\\").replace("\"", "\\\"");
    try {
      new Interpreter().eval("greeting = \"Hello " + value + "\";");
    } catch (EvalError ignored) {
      // Double-quoted string literals can't contain line breaks.
    }
  }
}
