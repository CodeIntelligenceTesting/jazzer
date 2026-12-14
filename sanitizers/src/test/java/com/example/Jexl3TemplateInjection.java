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
import java.io.StringWriter;
import org.apache.commons.jexl3.JexlBuilder;
import org.apache.commons.jexl3.JxltEngine;
import org.apache.commons.jexl3.MapContext;

/** Concatenates fuzzer data into the text of a JEXL template. */
public class Jexl3TemplateInjection {
  private static final JxltEngine jxlt = new JexlBuilder().create().createJxltEngine();

  public static void fuzzerTestOneInput(FuzzedDataProvider data) {
    String template = "Hello " + data.consumeRemainingAsString() + "!";
    try {
      jxlt.createTemplate(template).evaluate(new MapContext(), new StringWriter());
    } catch (RuntimeException ignored) {
      // Besides syntax errors, the template may throw any exception when it renders.
    }
  }
}
