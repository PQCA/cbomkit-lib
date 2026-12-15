package org.pqca.source;

import jakarta.annotation.Nonnull;
import org.pqca.scan.Language;

import java.nio.file.Path;
import java.util.Objects;

public record
    SourceFile(@Nonnull Path path, @Nonnull Language language, @Nonnull String sonarLanguage) {
  public SourceFile {
    Objects.requireNonNull(path, "path is null");
    Objects.requireNonNull(language, "language is null");
    Objects.requireNonNull(sonarLanguage, "sonarLanguage is null");
  }
}