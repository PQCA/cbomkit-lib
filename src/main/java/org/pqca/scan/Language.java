package org.pqca.scan;

import jakarta.annotation.Nonnull;

public enum Language {
  // To avoid conflicting with the current definition this requires both field, but they could be
  // implicit unless both are passed
  JAVA(".java", "java"),
  PYTHON(".py", "python"),
  GO(".go", "go"),
  CSHARP(".cs", "cs");

  @Nonnull private final String fileExtension;
  @Nonnull private final String sonarKey;

  Language(@Nonnull String fileExtension, @Nonnull String sonarKey) {
    this.fileExtension = fileExtension;
    this.sonarKey = sonarKey;
  }

  @Nonnull
  public String fileExtension() {
    return fileExtension;
  }

  @Nonnull
  public String sonarKey() {
    return sonarKey;
  }
}
