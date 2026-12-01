#
# Copyright 2026 Code Intelligence GmbH
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

load("@rules_java//toolchains:remote_java_repository.bzl", "remote_java_repository")

# rules_java doesn't provide JDK 27, which is used to test Jazzer on the latest JDK.
def _remote_jdk27_repos(_):
    remote_java_repository(
        name = "remote_jdk27_linux",
        target_compatible_with = [
            "@platforms//os:linux",
            "@platforms//cpu:x86_64",
        ],
        sha256 = "c4d7bf4c80a21e935187ecdcb111e4b2f14e1fdd18364974fe7f7da54b12bea0",
        strip_prefix = "zulu27.30.201-ca-jdk27.0.1.1-linux_x64",
        urls = [
            "https://cdn.azul.com/zulu/bin/zulu27.30.201-ca-jdk27.0.1.1-linux_x64.tar.gz",
        ],
        version = "27",
    )
    remote_java_repository(
        name = "remote_jdk27_linux_aarch64",
        target_compatible_with = [
            "@platforms//os:linux",
            "@platforms//cpu:aarch64",
        ],
        sha256 = "18875b92ad2535230a13175f718933f7cc0593b4affa2dab442815ec245dacbb",
        strip_prefix = "zulu27.30.201-ca-jdk27.0.1.1-linux_aarch64",
        urls = [
            "https://cdn.azul.com/zulu/bin/zulu27.30.201-ca-jdk27.0.1.1-linux_aarch64.tar.gz",
        ],
        version = "27",
    )
    remote_java_repository(
        name = "remote_jdk27_macos_aarch64",
        target_compatible_with = [
            "@platforms//os:macos",
            "@platforms//cpu:aarch64",
        ],
        sha256 = "1d28430a13d257248856792e0131d845cbe324145971df7c9716ec2a92ac0fca",
        # Unlike older Zulu releases, the macOS archives contain an app bundle.
        strip_prefix = "zulu27.30.201-ca-jdk27.0.1.1-macosx_aarch64/Contents/Home",
        urls = [
            "https://cdn.azul.com/zulu/bin/zulu27.30.201-ca-jdk27.0.1.1-macosx_aarch64.tar.gz",
        ],
        version = "27",
    )
    remote_java_repository(
        name = "remote_jdk27_macos",
        target_compatible_with = [
            "@platforms//os:macos",
            "@platforms//cpu:x86_64",
        ],
        sha256 = "271f8d1bb2f692bdc981799e8f251133c854cc5c1edafa80298a461bb8909dec",
        strip_prefix = "zulu27.30.201-ca-jdk27.0.1.1-macosx_x64/Contents/Home",
        urls = [
            "https://cdn.azul.com/zulu/bin/zulu27.30.201-ca-jdk27.0.1.1-macosx_x64.tar.gz",
        ],
        version = "27",
    )
    remote_java_repository(
        name = "remote_jdk27_windows",
        target_compatible_with = [
            "@platforms//os:windows",
            "@platforms//cpu:x86_64",
        ],
        sha256 = "f5424ea36f832aa28a0441a57ffb1dfe2cd3d903802c0a36d22576b1acc430ec",
        strip_prefix = "zulu27.30.201-ca-jdk27.0.1.1-win_x64",
        urls = [
            "https://cdn.azul.com/zulu/bin/zulu27.30.201-ca-jdk27.0.1.1-win_x64.zip",
        ],
        version = "27",
    )

remote_jdk27_repos = module_extension(_remote_jdk27_repos)
