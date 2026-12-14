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
 * Passes fuzzer data to JavaScript code that concatenates it into a string literal of code it
 * evaluates with {@code eval}, in a Rhino context whose ClassShutter hides all Java classes outside
 * of the application.
 */
public class RhinoClassShutterInjection {
  public static void fuzzerTestOneInput(FuzzedDataProvider data) {
    Context context = Context.enter();
    try {
      context.setClassShutter(className -> className.startsWith("com.example."));
      ScriptableObject scope = context.initStandardObjects();
      ScriptableObject.putProperty(scope, "name", data.consumeRemainingAsString());
      context.evaluateString(
          scope, "eval(\"var greeting = 'Hello \" + name + \"';\");", "greeting.js", 1, null);
    } catch (RhinoException ignored) {
      // Besides syntax errors, the evaluated code may throw any exception when it runs.
    } finally {
      Context.exit();
    }
  }
}
