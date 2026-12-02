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
import com.hubspot.jinjava.Jinjava;
import java.util.Collections;

/**
 * Concatenates fuzzer data into a template comment. Jinjava neither renders nor outputs comments,
 * so exploiting this requires closing the comment.
 */
public class JinjavaCommentInjection {
  private static final Jinjava jinjava = new Jinjava();

  public static void fuzzerTestOneInput(FuzzedDataProvider data) {
    String template = "{# Last edited by " + data.consumeRemainingAsString() + " #}<p>Hi</p>";
    try {
      jinjava.render(template, Collections.emptyMap());
    } catch (RuntimeException ignored) {
      // Jinjava throws e.g. FatalTemplateErrorsException for invalid templates.
    }
  }
}
