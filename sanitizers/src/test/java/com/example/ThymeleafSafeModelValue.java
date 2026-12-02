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
import org.thymeleaf.TemplateEngine;
import org.thymeleaf.context.Context;

/** Passes fuzzer data only as a model value, which Thymeleaf never evaluates as an expression. */
public class ThymeleafSafeModelValue {
  private static final TemplateEngine engine = new TemplateEngine();
  private static final String TEMPLATE =
      "<p th:text=\"${name}\"></p><p th:utext=\"${name}\"></p><p>[[${name}]]</p>";

  public static void fuzzerTestOneInput(FuzzedDataProvider data) {
    Context context = new Context();
    context.setVariable("name", data.consumeRemainingAsString());
    engine.process(TEMPLATE, context);
  }
}
