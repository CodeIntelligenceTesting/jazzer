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

import static com.code_intelligence.jazzer.mutation.combinator.MutatorCombinators.mutateProduct;
import static com.code_intelligence.jazzer.mutation.combinator.MutatorCombinators.mutateThenMapToImmutable;
import static com.code_intelligence.jazzer.mutation.support.Preconditions.require;

import com.code_intelligence.jazzer.mutation.annotation.InRange;
import com.code_intelligence.jazzer.mutation.annotation.NotNull;
import com.code_intelligence.jazzer.mutation.api.ExtendedMutatorFactory;
import com.code_intelligence.jazzer.mutation.api.MutatorFactory;
import com.code_intelligence.jazzer.mutation.api.SerializingMutator;
import com.code_intelligence.jazzer.mutation.support.TypeHolder;
import java.lang.reflect.AnnotatedType;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.Optional;

final class BigDecimalMutatorFactory implements MutatorFactory {
  private static final int MAX_ABS_SCALE = 1000;
  private static final AnnotatedType SCALE_TYPE =
      new TypeHolder<
          @NotNull @InRange(min = -MAX_ABS_SCALE, max = MAX_ABS_SCALE)
          Integer>() {}.annotatedType();
  private static final AnnotatedType UNSCALED_TYPE =
      new TypeHolder<@NotNull BigInteger>() {}.annotatedType();

  @Override
  public Optional<SerializingMutator<?>> tryCreate(
      AnnotatedType type, ExtendedMutatorFactory factory) {
    if (type.getType() != BigDecimal.class) {
      return Optional.empty();
    }

    // Put the variable-length integer last so exclusive serialization can omit its length prefix.
    return factory
        .tryCreate(SCALE_TYPE)
        .flatMap(
            scale ->
                factory.tryCreate(UNSCALED_TYPE).map(unscaled -> mutateProduct(scale, unscaled)))
        .map(
            product ->
                mutateThenMapToImmutable(
                    product,
                    parts -> new BigDecimal((BigInteger) parts[1], (int) parts[0]),
                    BigDecimalMutatorFactory::toParts,
                    inCycle -> "BigDecimal"));
  }

  private static Object[] toParts(BigDecimal value) {
    int scale = value.scale();
    require(
        scale >= -MAX_ABS_SCALE && scale <= MAX_ABS_SCALE,
        "BigDecimal scale must be between -" + MAX_ABS_SCALE + " and " + MAX_ABS_SCALE);
    return new Object[] {scale, value.unscaledValue()};
  }
}
