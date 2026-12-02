/*
 * Copyright 2026 Code Intelligence GmbH
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.example;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import java.io.StringWriter;
import org.apache.velocity.VelocityContext;
import org.apache.velocity.app.VelocityEngine;
import org.apache.velocity.exception.VelocityException;

/**
 * Passes fuzzer data only as a value, but the trusted template evaluates that value as a template
 * with the #evaluate directive.
 */
public class VelocityEvaluateDirective {
  private static final VelocityEngine engine = new VelocityEngine();
  private static final String TEMPLATE = "<p>About me: #evaluate($bio)</p>";

  static {
    engine.init();
  }

  public static void fuzzerTestOneInput(FuzzedDataProvider data) {
    VelocityContext context = new VelocityContext();
    context.put("bio", data.consumeRemainingAsString());
    try {
      engine.evaluate(context, new StringWriter(), "profile", TEMPLATE);
    } catch (VelocityException ignored) {
    }
  }
}
