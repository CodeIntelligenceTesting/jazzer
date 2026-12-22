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
import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import org.junit.jupiter.api.Test;

class BigDecimalMutatorTest {
  @SuppressWarnings("unchecked")
  private final SerializingMutator<BigDecimal> mutator =
      (SerializingMutator<BigDecimal>)
          ChainedMutatorFactory.of(LangMutators.newFactories())
              .createOrThrow(new TypeHolder<@NotNull BigDecimal>() {}.annotatedType());

  @Test
  void preservesPrecisionAndScaleOfConsecutiveValues() throws IOException {
    BigDecimal[] values = {
      new BigDecimal("1.0"),
      new BigDecimal("1.00"),
      new BigDecimal("0.000"),
      new BigDecimal("-123456789012345678901234567890.1200"),
      new BigDecimal("1E+1000"),
      new BigDecimal("1E-1000")
    };
    ByteArrayOutputStream buffer = new ByteArrayOutputStream();
    DataOutputStream out = new DataOutputStream(buffer);
    for (BigDecimal value : values) {
      mutator.write(value, out);
    }
    DataInputStream in = new DataInputStream(new ByteArrayInputStream(buffer.toByteArray()));
    for (BigDecimal value : values) {
      assertThat(mutator.read(in)).isEqualTo(value);
    }
  }

  @Test
  void mutatesOneComponentAtATime() {
    BigDecimal value = new BigDecimal("12.30");
    try (MockPseudoRandom prng = mockPseudoRandom(1, true, true)) {
      assertThat(mutator.mutate(value, prng)).isEqualTo(new BigDecimal("12.31"));
    }
    try (MockPseudoRandom prng = mockPseudoRandom(0, 1, 3L)) {
      assertThat(mutator.mutate(value, prng)).isEqualTo(new BigDecimal("1.230"));
    }
  }

  @Test
  void combinesScaleAndUnscaledValueFromDifferentParents() {
    try (MockPseudoRandom prng = mockPseudoRandom(0, 1)) {
      assertThat(mutator.crossOver(new BigDecimal("0.00"), new BigDecimal("-1.23E+5"), prng))
          .isEqualTo(new BigDecimal("-1.23"));
    }
  }

  @Test
  void boundsScalesFromArbitraryInputs() throws IOException {
    assertThat(mutator.readExclusive(new ByteArrayInputStream(new byte[0])))
        .isEqualTo(BigDecimal.ZERO);
    for (int scale : new int[] {Integer.MIN_VALUE, Integer.MAX_VALUE}) {
      byte[] input = ByteBuffer.allocate(5).putInt(scale).put((byte) -1).array();
      BigDecimal value = mutator.readExclusive(new ByteArrayInputStream(input));
      assertThat(value.scale()).isAtLeast(-1000);
      assertThat(value.scale()).isAtMost(1000);
      assertThat(value.unscaledValue()).isEqualTo(BigInteger.ONE.negate());
    }
  }

  @Test
  void rejectsScalesThatWouldChangeOnReplay() {
    for (int scale : new int[] {-1001, 1001, Integer.MIN_VALUE}) {
      BigDecimal value = new BigDecimal(BigInteger.ONE, scale);
      assertThrows(
          IllegalArgumentException.class,
          () -> mutator.writeExclusive(value, new ByteArrayOutputStream()));
    }
  }
}
