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
 * Concatenates fuzzer data into a double-quoted string literal of a BeanShell script. BeanShell
 * never interpolates string literals, so exploiting this requires breaking out of the quotes.
 */
public class BeanShellInjection {
  public static void fuzzerTestOneInput(FuzzedDataProvider data) {
    String script = "greeting = \"Hello " + data.consumeRemainingAsString() + "\";";
    try {
      new Interpreter().eval(script);
    } catch (EvalError ignored) {
    }
  }
}
