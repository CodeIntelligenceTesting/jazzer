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

import java.io.ByteArrayInputStream;
import org.apache.xerces.parsers.DOMParser;
import org.xml.sax.InputSource;
import org.xml.sax.helpers.DefaultHandler;

/** Parses fuzzer data with the native Apache Xerces DOM parser, which isn't a JAXP parser. */
public class XxeXercesDomParser {
  public static void fuzzerTestOneInput(byte[] data) {
    DOMParser parser = new DOMParser();
    parser.setErrorHandler(new DefaultHandler());
    try {
      parser.parse(new InputSource(new ByteArrayInputStream(data)));
      parser.getDocument();
    } catch (Exception ignored) {
    }
  }
}
