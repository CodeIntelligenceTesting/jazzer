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
import org.mozilla.javascript.Context;
import org.mozilla.javascript.RhinoException;
import org.mozilla.javascript.ScriptableObject;

/**
 * Concatenates fuzzer data into a single-quoted string literal of a script evaluated by Rhino with
 * its default settings, which allow calls to Java methods.
 */
public class RhinoInjection {
  public static void fuzzerTestOneInput(FuzzedDataProvider data) {
    String script = "var greeting = 'Hello " + data.consumeRemainingAsString() + "';";
    Context context = Context.enter();
    try {
      ScriptableObject scope = context.initStandardObjects();
      context.evaluateString(scope, script, "greeting.js", 1, null);
    } catch (RhinoException ignored) {
      // Besides syntax errors, the script may throw any exception when it runs.
    } finally {
      Context.exit();
    }
  }
}
