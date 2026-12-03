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
import org.w3c.dom.DOMErrorHandler;
import org.w3c.dom.bootstrap.DOMImplementationRegistry;
import org.w3c.dom.ls.DOMImplementationLS;
import org.w3c.dom.ls.LSInput;
import org.w3c.dom.ls.LSParser;

/** Parses fuzzer data into a DOM document with the DOM Load and Save API. */
public class XxeLsParser {
  private static final DOMImplementationLS ls;

  static {
    try {
      ls = (DOMImplementationLS) DOMImplementationRegistry.newInstance().getDOMImplementation("LS");
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  public static void fuzzerTestOneInput(byte[] data) {
    LSParser parser = ls.createLSParser(DOMImplementationLS.MODE_SYNCHRONOUS, null);
    parser.getDomConfig().setParameter("error-handler", (DOMErrorHandler) error -> true);
    LSInput input = ls.createLSInput();
    input.setByteStream(new ByteArrayInputStream(data));
    try {
      parser.parse(input);
    } catch (RuntimeException ignored) {
    }
  }
}
