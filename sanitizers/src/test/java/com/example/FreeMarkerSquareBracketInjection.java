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
import freemarker.core.TemplateClassResolver;
import freemarker.template.Configuration;
import freemarker.template.Template;
import freemarker.template.TemplateExceptionHandler;
import java.io.StringReader;
import java.io.StringWriter;
import java.util.Collections;

/**
 * Concatenates fuzzer data into a template comment with the square bracket tag ([#...]) and
 * interpolation ([=...]) syntax configured.
 */
public class FreeMarkerSquareBracketInjection {
  private static final Configuration configuration =
      new Configuration(Configuration.VERSION_2_3_34);

  static {
    configuration.setNewBuiltinClassResolver(TemplateClassResolver.SAFER_RESOLVER);
    configuration.setTagSyntax(Configuration.SQUARE_BRACKET_TAG_SYNTAX);
    configuration.setInterpolationSyntax(Configuration.SQUARE_BRACKET_INTERPOLATION_SYNTAX);
    configuration.setTemplateExceptionHandler(TemplateExceptionHandler.RETHROW_HANDLER);
    configuration.setLogTemplateExceptions(false);
  }

  public static void fuzzerTestOneInput(FuzzedDataProvider data) {
    String template = "[#-- Last edited by " + data.consumeRemainingAsString() + " --]<p>Hi</p>";
    try {
      new Template("t", new StringReader(template), configuration)
          .process(Collections.emptyMap(), new StringWriter());
    } catch (Exception ignored) {
    }
  }
}
