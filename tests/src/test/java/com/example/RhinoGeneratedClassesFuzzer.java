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

import org.mozilla.javascript.Context;
import org.mozilla.javascript.ScriptableObject;

/**
 * Evaluates a script on every run, which Rhino compiles into new classes each time. If Jazzer
 * instrumented these classes, every run would add coverage counters until there are none left.
 */
public class RhinoGeneratedClassesFuzzer {
  private static final String SCRIPT = createScript();

  private static String createScript() {
    StringBuilder script = new StringBuilder();
    for (int i = 0; i < 50; i++) {
      script.append(String.format("function f%d(x) { return x > %d ? x - 1 : x + 1; }%n", i, i));
    }
    return script.append("f0(input);").toString();
  }

  public static void fuzzerTestOneInput(byte[] data) {
    Context context = Context.enter();
    try {
      ScriptableObject scope = context.initStandardObjects();
      ScriptableObject.putProperty(scope, "input", data.length);
      context.evaluateString(scope, SCRIPT, "script.js", 1, null);
    } finally {
      Context.exit();
    }
  }
}
