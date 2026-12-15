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

package com.code_intelligence.jazzer.sanitizers;

import static com.google.common.truth.Truth.assertThat;
import static java.lang.invoke.MethodType.methodType;

import java.io.Reader;
import java.io.StringReader;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import javax.script.ScriptEngine;
import org.apache.commons.jexl3.scripting.JexlScriptEngine;
import org.junit.jupiter.api.Test;

public class ScriptEngineInjectionTest {
  // A JEXL string literal that contains the payload of the generic check. Outside of Jazzer, a
  // finding reported by the generic check is thrown.
  private static final String SCRIPT = "'\"jaz\"+\"zer\"'";

  @Test
  void genericCheckSkipsEnginesWithSpecificDetection() throws Throwable {
    // Also covers subclasses of these engines.
    ScriptEngine engine = new JexlScriptEngine() {};

    ScriptEngineInjection.checkScriptEngineExecuteString(null, engine, new Object[] {SCRIPT}, 0);

    MethodHandle eval =
        MethodHandles.publicLookup()
            .findVirtual(ScriptEngine.class, "eval", methodType(Object.class, Reader.class));
    Object result =
        ScriptEngineInjection.checkScriptEngineExecute(
            eval, engine, new Object[] {new StringReader(SCRIPT)}, 0);
    assertThat(result).isEqualTo("\"jaz\"+\"zer\"");
  }
}
