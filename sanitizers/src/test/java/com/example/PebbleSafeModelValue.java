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
import io.pebbletemplates.pebble.PebbleEngine;
import io.pebbletemplates.pebble.template.PebbleTemplate;
import java.io.IOException;
import java.io.StringWriter;
import java.util.HashMap;
import java.util.Map;

/** Passes fuzzer data only as a value, which Pebble never compiles as template code. */
public class PebbleSafeModelValue {
  private static final PebbleTemplate template =
      new PebbleEngine.Builder()
          .build()
          .getLiteralTemplate(
              "Hello {{ name }}! {{ \"Hi #{name}\" }} {% if name == 'admin' %}Admin{% endif %}");

  public static void fuzzerTestOneInput(FuzzedDataProvider data) throws IOException {
    Map<String, Object> context = new HashMap<>();
    context.put("name", data.consumeRemainingAsString());
    template.evaluate(new StringWriter(), context);
  }
}
