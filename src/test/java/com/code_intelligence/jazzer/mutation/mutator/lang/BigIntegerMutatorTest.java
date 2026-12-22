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

package com.code_intelligence.jazzer.mutation.mutator.lang;

import static com.code_intelligence.jazzer.mutation.support.TestSupport.mockPseudoRandom;
import static com.google.common.truth.Truth.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.code_intelligence.jazzer.mutation.annotation.NotNull;
import com.code_intelligence.jazzer.mutation.api.SerializingMutator;
import com.code_intelligence.jazzer.mutation.engine.ChainedMutatorFactory;
import com.code_intelligence.jazzer.mutation.support.TestSupport.MockPseudoRandom;
import com.code_intelligence.jazzer.mutation.support.TypeHolder;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import org.junit.jupiter.api.Test;

class BigIntegerMutatorTest {
  @SuppressWarnings("unchecked")
  private final SerializingMutator<BigInteger> mutator =
      (SerializingMutator<BigInteger>)
          ChainedMutatorFactory.of(LangMutators.newFactories())
              .createOrThrow(new TypeHolder<@NotNull BigInteger>() {}.annotatedType());

  @Test
  void readsEmptyAndSignedExclusiveInputs() throws IOException {
    assertThat(mutator.readExclusive(new ByteArrayInputStream(new byte[0])))
        .isEqualTo(BigInteger.ZERO);
    assertThat(mutator.readExclusive(new ByteArrayInputStream(new byte[] {(byte) 0x80})))
        .isEqualTo(BigInteger.valueOf(-128));
    assertThat(mutator.readExclusive(new ByteArrayInputStream(new byte[] {0, (byte) 0x80})))
        .isEqualTo(BigInteger.valueOf(128));
  }

  @Test
  void mutatesPastLongLimitsAndRoundTripsConsecutiveValues() throws IOException {
    BigInteger positive;
    BigInteger negative;
    try (MockPseudoRandom prng = mockPseudoRandom(true, true, true, false)) {
      positive = mutator.mutate(BigInteger.valueOf(Long.MAX_VALUE), prng);
      negative = mutator.mutate(BigInteger.valueOf(Long.MIN_VALUE), prng);
    }
    assertThat(positive).isEqualTo(new BigInteger("9223372036854775808"));
    assertThat(negative).isEqualTo(new BigInteger("-9223372036854775809"));

    ByteArrayOutputStream buffer = new ByteArrayOutputStream();
    DataOutputStream out = new DataOutputStream(buffer);
    mutator.write(positive, out);
    mutator.write(negative, out);
    DataInputStream in = new DataInputStream(new ByteArrayInputStream(buffer.toByteArray()));
    assertThat(mutator.read(in)).isEqualTo(positive);
    assertThat(mutator.read(in)).isEqualTo(negative);
  }

  @Test
  void arithmeticStaysWithinTheSignedByteLimit() throws IOException {
    byte[] oversized = new byte[1001];
    oversized[0] = (byte) 0x80;
    BigInteger min = mutator.readExclusive(new ByteArrayInputStream(oversized));
    assertThat(min).isEqualTo(BigInteger.ONE.shiftLeft(7999).negate());
    BigInteger max = min.not();

    try (MockPseudoRandom prng = mockPseudoRandom(true, true, true, false)) {
      assertThat(mutator.mutate(max, prng)).isEqualTo(max.subtract(BigInteger.ONE));
      assertThat(mutator.mutate(min, prng)).isEqualTo(min.add(BigInteger.ONE));
    }
  }

  @Test
  void rejectsValuesThatWouldBeTruncatedOnReplay() {
    BigInteger tooLarge = BigInteger.ONE.shiftLeft(7999);
    assertThrows(
        IllegalArgumentException.class,
        () -> mutator.writeExclusive(tooLarge, new ByteArrayOutputStream()));
  }

  @Test
  void crossOverDoesNotJustAddRedundantSignBytes() {
    // Inserting 0x00 before 0x01 changes the bytes but still represents 1.
    try (MockPseudoRandom prng = mockPseudoRandom(1, 1, 0)) {
      assertThat(mutator.crossOver(BigInteger.ONE, BigInteger.ZERO, prng))
          .isNoneOf(BigInteger.ONE, BigInteger.ZERO);
    }
  }
}
