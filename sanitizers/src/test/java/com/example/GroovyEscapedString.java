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
import org.codehaus.groovy.control.CompilationFailedException;

/**
 * Escapes backslashes and single quotes in fuzzer data before concatenating it into a single-quoted
 * string literal of a Groovy script, so that Groovy never parses the data as code.
 */
public class GroovyEscapedString {
  public static void fuzzerTestOneInput(FuzzedDataProvider data) {
    String value = data.consumeRemainingAsString().replace("\\", "\\\\").replace("'", "\\'");
    try {
      new GroovyShell().evaluate("return 'Hello " + value + "'");
    } catch (CompilationFailedException ignored) {
      // Single-quoted string literals can't contain line breaks.
    }
  }
}
