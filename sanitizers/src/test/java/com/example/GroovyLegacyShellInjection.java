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
import groovy.lang.GroovyShell;

/**
 * Concatenates fuzzer data into a double-quoted string literal of a script that is parsed by the
 * ANTLR 2 based parser of Groovy 2.5. Groovy interpolates expressions in such literals.
 */
public class GroovyLegacyShellInjection {
  public static void fuzzerTestOneInput(FuzzedDataProvider data) {
    String script = "return \"Hello " + data.consumeRemainingAsString() + "\"";
    try {
      new GroovyShell().evaluate(script);
    } catch (Exception ignored) {
      // Besides compilation errors, the script may throw any exception when it runs.
    }
  }
}
