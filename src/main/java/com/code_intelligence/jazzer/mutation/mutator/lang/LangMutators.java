/*
 * Copyright 2024 Code Intelligence GmbH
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

import com.code_intelligence.jazzer.mutation.api.MutatorFactory;
import com.code_intelligence.jazzer.mutation.support.ValuePoolRegistry;
import java.util.stream.Stream;

public final class LangMutators {
  private LangMutators() {}

  public static Stream<MutatorFactory> newFactories() {
    return newFactories(null);
  }

  public static Stream<MutatorFactory> newFactories(ValuePoolRegistry valuePoolRegistry) {
    return Stream.of(
        // DON'T EVER SORT THESE! The order is important for the mutator engine to work correctly.
        new NullableMutatorFactory(),
        new ElementOfMutatorFactory(),
        new ValuePoolMutatorFactory(valuePoolRegistry),
        new BooleanMutatorFactory(),
        new FloatingPointMutatorFactory(),
        new IntegralMutatorFactory(),
        new BigIntegerMutatorFactory(),
        new BigDecimalMutatorFactory(),
        new StringMutatorFactory(),
        new EnumMutatorFactory(),
        new InputStreamMutatorFactory(),
        new PrimitiveArrayMutatorFactory());
  }
}
