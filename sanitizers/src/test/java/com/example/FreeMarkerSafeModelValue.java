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
import freemarker.template.Configuration;
import freemarker.template.Template;
import java.io.StringReader;
import java.io.StringWriter;
import java.util.Collections;

/** Passes fuzzer data only as a value, which FreeMarker never parses as template code. */
public class FreeMarkerSafeModelValue {
  private static final Configuration configuration =
      new Configuration(Configuration.VERSION_2_3_34);
  private static final String TEMPLATE =
      "Hello ${name}! <#assign greeting = \"Hi ${name}\">${greeting}"
          + "<#if name == 'admin'>Admin</#if>";

  public static void fuzzerTestOneInput(FuzzedDataProvider data) throws Exception {
    new Template("greeting", new StringReader(TEMPLATE), configuration)
        .process(
            Collections.singletonMap("name", data.consumeRemainingAsString()), new StringWriter());
  }
}
