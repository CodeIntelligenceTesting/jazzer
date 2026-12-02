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

import java.util.Arrays;

/** Runs with native access denied, see BUILD.bazel. */
public class NativeAccessTest {
  public static void main(String[] args) {
    boolean enableAgent = !Arrays.asList(args).contains("--without_agent");
    String version = System.getProperty("java.specification.version");
    // Older JDKs ignore --illegal-native-access, which was added in JDK 24.
    boolean nativeAccessDenied = !version.startsWith("1.") && Integer.parseInt(version) >= 24;
    // By default, installing the agent loads Jazzer's native library. Without the agent, e.g. in
    // JUnit regression tests with hooks disabled, no native access is needed.
    boolean expectFailure = enableAgent && nativeAccessDenied;
    try {
      AgentInstaller.install(enableAgent);
    } catch (IllegalStateException e) {
      if (expectFailure && e.getMessage().contains("--enable-native-access=ALL-UNNAMED")) {
        return;
      }
      throw e;
    }
    if (expectFailure) {
      throw new IllegalStateException("Expected AgentInstaller.install to fail");
    }
  }
}
