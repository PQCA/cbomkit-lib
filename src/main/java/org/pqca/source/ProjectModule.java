package org.pqca.source;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.nio.file.Path;
import java.util.List;
import java.util.Objects;
import org.pqca.scan.Language;

public record ProjectModule(@Nonnull Language language, @Nonnull String identifier,
    @Nonnull Path root, @Nullable String buildFile, @Nonnull List<SourceFile> files) {
  public ProjectModule {
    Objects.requireNonNull(language, "language is null");
    Objects.requireNonNull(identifier, "identifier is null");
    Objects.requireNonNull(root, "root is null");
    files = List.copyOf(files);
  }
}
