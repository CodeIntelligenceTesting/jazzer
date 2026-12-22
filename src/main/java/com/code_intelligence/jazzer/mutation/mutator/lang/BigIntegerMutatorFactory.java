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

import static com.code_intelligence.jazzer.mutation.combinator.MutatorCombinators.mutateThenMapToImmutable;
import static com.code_intelligence.jazzer.mutation.support.Preconditions.require;

import com.code_intelligence.jazzer.mutation.annotation.WithLength;
import com.code_intelligence.jazzer.mutation.api.Debuggable;
import com.code_intelligence.jazzer.mutation.api.ExtendedMutatorFactory;
import com.code_intelligence.jazzer.mutation.api.MutatorFactory;
import com.code_intelligence.jazzer.mutation.api.PseudoRandom;
import com.code_intelligence.jazzer.mutation.api.SerializingMutator;
import com.code_intelligence.jazzer.mutation.mutator.libfuzzer.LibFuzzerMutatorFactory;
import com.code_intelligence.jazzer.mutation.support.TypeHolder;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.AnnotatedType;
import java.math.BigInteger;
import java.util.Optional;
import java.util.function.Predicate;

final class BigIntegerMutatorFactory implements MutatorFactory {
  // BigInteger's two's-complement representation needs at least one byte, even for zero.
  private static final AnnotatedType BYTE_ARRAY_TYPE =
      new TypeHolder<byte @WithLength(min = 1) []>() {}.annotatedType();
  private static final int MAX_BYTES = BYTE_ARRAY_TYPE.getAnnotation(WithLength.class).max();
  // BigInteger.bitLength() excludes the sign bit.
  private static final int MAX_BIT_LENGTH = MAX_BYTES * Byte.SIZE - 1;

  @Override
  @SuppressWarnings("unchecked")
  public Optional<SerializingMutator<?>> tryCreate(
      AnnotatedType type, ExtendedMutatorFactory factory) {
    if (type.getType() != BigInteger.class) {
      return Optional.empty();
    }
    return LibFuzzerMutatorFactory.tryCreate(BYTE_ARRAY_TYPE)
        .map(bytes -> new BigIntegerMutator((SerializingMutator<byte[]>) bytes));
  }

  private static final class BigIntegerMutator extends SerializingMutator<BigInteger> {
    private final SerializingMutator<BigInteger> byteBased;

    BigIntegerMutator(SerializingMutator<byte[]> bytes) {
      byteBased = mutateThenMapToImmutable(bytes, BigInteger::new, BigIntegerMutator::toBytes);
    }

    private static byte[] toBytes(BigInteger value) {
      require(
          value.bitLength() <= MAX_BIT_LENGTH, "BigInteger exceeds " + MAX_BYTES + " signed bytes");
      return value.toByteArray();
    }

    @Override
    public BigInteger init(PseudoRandom prng) {
      if (prng.trueInOneOutOf(4)) {
        return BigInteger.valueOf(prng.closedRange(-1, 1));
      }
      return byteBased.init(prng);
    }

    @Override
    public BigInteger mutate(BigInteger value, PseudoRandom prng) {
      BigInteger mutated;
      if (prng.choice()) {
        mutated = prng.choice() ? value.add(BigInteger.ONE) : value.subtract(BigInteger.ONE);
      } else {
        mutated = byteBased.mutate(value, prng);
      }
      // A byte edit can just extend the sign. Flipping the low bit also steps inward at either
      // limit.
      return mutated.equals(value) || mutated.bitLength() > MAX_BIT_LENGTH
          ? value.flipBit(0)
          : mutated;
    }

    @Override
    public BigInteger crossOver(BigInteger value, BigInteger otherValue, PseudoRandom prng) {
      BigInteger result = byteBased.crossOver(value, otherValue, prng);
      if (!result.equals(value) && !result.equals(otherValue)) {
        return result;
      }
      BigInteger changed = value.flipBit(0);
      return changed.equals(otherValue) ? value.flipBit(1) : changed;
    }

    @Override
    public BigInteger read(DataInputStream in) throws IOException {
      return byteBased.read(in);
    }

    @Override
    public void write(BigInteger value, DataOutputStream out) throws IOException {
      byteBased.write(value, out);
    }

    @Override
    public BigInteger readExclusive(InputStream in) throws IOException {
      return byteBased.readExclusive(in);
    }

    @Override
    public void writeExclusive(BigInteger value, OutputStream out) throws IOException {
      byteBased.writeExclusive(value, out);
    }

    @Override
    public BigInteger detach(BigInteger value) {
      return value;
    }

    @Override
    public boolean hasFixedSize() {
      return false;
    }

    @Override
    public String toDebugString(Predicate<Debuggable> isInCycle) {
      return "BigInteger";
    }
  }
}
