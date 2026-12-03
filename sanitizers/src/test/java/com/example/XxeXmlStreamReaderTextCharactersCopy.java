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
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamReader;

/**
 * Copies the text of fuzzer data out of a StAX stream reader in chunks that are shorter than the
 * canary.
 */
public class XxeXmlStreamReaderTextCharactersCopy {
  private static final XMLInputFactory factory = XMLInputFactory.newInstance();

  public static void fuzzerTestOneInput(byte[] data) throws Exception {
    char[] buffer = new char[8];
    try {
      XMLStreamReader reader = factory.createXMLStreamReader(new ByteArrayInputStream(data));
      while (reader.hasNext()) {
        if (reader.next() == XMLStreamConstants.CHARACTERS) {
          int start = 0;
          int copied;
          while ((copied = reader.getTextCharacters(start, buffer, 0, buffer.length)) > 0) {
            start += copied;
          }
        }
      }
    } catch (Exception ignored) {
    }
  }
}
