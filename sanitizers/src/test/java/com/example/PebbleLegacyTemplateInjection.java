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
import com.mitchellbosecke.pebble.PebbleEngine;
import java.io.IOException;
import java.io.StringWriter;
import java.util.Collections;

/**
 * Concatenates fuzzer data into a single-quoted string literal of a template compiled by a Pebble
 * release that still uses the com.mitchellbosecke.pebble package.
 */
public class PebbleLegacyTemplateInjection {
  private static final PebbleEngine engine = new PebbleEngine.Builder().build();

  public static void fuzzerTestOneInput(FuzzedDataProvider data) throws IOException {
    String template =
        "{% set greeting = 'Hello " + data.consumeRemainingAsString() + "' %}{{ greeting }}";
    try {
      engine.getLiteralTemplate(template).evaluate(new StringWriter(), Collections.emptyMap());
    } catch (RuntimeException ignored) {
      // Besides PebbleException, Pebble throws e.g. NumberFormatException for invalid templates.
    }
  }
}
