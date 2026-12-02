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
 * Uses ?eval to "parse JSON" from fuzzer data in a template that is created once, before fuzzing
 * starts. ?eval evaluates FreeMarker expressions, which can read any variable.
 */
public class FreeMarkerEvalInjection {
  private static Template template;

  public static void fuzzerInitialize() throws Exception {
    Configuration configuration = new Configuration(Configuration.VERSION_2_3_34);
    configuration.setNewBuiltinClassResolver(TemplateClassResolver.SAFER_RESOLVER);
    configuration.setTemplateExceptionHandler(TemplateExceptionHandler.RETHROW_HANDLER);
    configuration.setLogTemplateExceptions(false);
    template =
        new Template(
            "settings",
            new StringReader("<#assign settings = settingsJson?eval>${settings.theme!}"),
            configuration);
  }

  public static void fuzzerTestOneInput(FuzzedDataProvider data) {
    try {
      template.process(
          Collections.singletonMap("settingsJson", data.consumeRemainingAsString()),
          new StringWriter());
    } catch (Exception ignored) {
    }
  }
}
