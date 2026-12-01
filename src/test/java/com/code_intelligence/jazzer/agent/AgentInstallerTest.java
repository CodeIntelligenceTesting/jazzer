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

package com.code_intelligence.jazzer.agent;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeNoException;

import org.junit.Test;

public class AgentInstallerTest {
  private static Throwable illegalCallerException(String message) {
    try {
      return (Throwable)
          Class.forName("java.lang.IllegalCallerException")
              .getConstructor(String.class)
              .newInstance(message);
    } catch (ReflectiveOperationException e) {
      // IllegalCallerException was added in Java 9.
      assumeNoException(e);
      throw new AssertionError(e);
    }
  }

  @Test
  public void detectsDeniedNativeAccess() {
    Throwable denied = illegalCallerException("Illegal native access from an unnamed module");
    assertTrue(
        AgentInstaller.isNativeAccessDenied(
            new RuntimeException(new ExceptionInInitializerError(denied))));
  }

  @Test
  public void ignoresOtherIllegalCallerExceptions() {
    Throwable other = illegalCallerException("module java.base does not open java.lang");
    assertFalse(AgentInstaller.isNativeAccessDenied(new RuntimeException(other)));
  }

  @Test(timeout = 10_000)
  public void handlesCyclicCauses() {
    RuntimeException first = new RuntimeException();
    RuntimeException second = new RuntimeException(first);
    first.initCause(second);
    assertFalse(AgentInstaller.isNativeAccessDenied(first));
  }
}
