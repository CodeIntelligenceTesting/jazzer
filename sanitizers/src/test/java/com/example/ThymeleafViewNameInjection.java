/*
 * Copyright 2026 Code Intelligence GmbH
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.example;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import org.thymeleaf.IEngineConfiguration;
import org.thymeleaf.TemplateEngine;
import org.thymeleaf.context.ExpressionContext;
import org.thymeleaf.exceptions.TemplateEngineException;
import org.thymeleaf.standard.expression.StandardExpressions;

/**
 * Mimics a Spring controller that returns a view name built from user input. Spring's ThymeleafView
 * parses view names containing "::" as fragment expressions, which Thymeleaf preprocesses, so
 * nested "__${...}__" expressions in the input are evaluated.
 */
public class ThymeleafViewNameInjection {
  private static final IEngineConfiguration configuration = new TemplateEngine().getConfiguration();

  public static void fuzzerTestOneInput(FuzzedDataProvider data) {
    String section = data.consumeRemainingAsString();
    String viewName = "user/" + section + "/welcome :: content";
    try {
      StandardExpressions.getExpressionParser(configuration)
          .parseExpression(new ExpressionContext(configuration), "~{" + viewName + "}");
    } catch (TemplateEngineException ignored) {
    }
  }
}
