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
import java.io.StringReader;
import javax.xml.stream.XMLEventReader;
import javax.xml.stream.XMLInputFactory;

/** Iterates over the events of fuzzer data with a StAX event reader without reading their text. */
public class XxeXmlEventReader {
  private static final XMLInputFactory factory = XMLInputFactory.newInstance();

  public static void fuzzerTestOneInput(FuzzedDataProvider data) throws Exception {
    try {
      XMLEventReader reader =
          factory.createXMLEventReader(new StringReader(data.consumeRemainingAsString()));
      while (reader.hasNext()) {
        reader.nextEvent();
      }
    } catch (Exception ignored) {
    }
  }
}
