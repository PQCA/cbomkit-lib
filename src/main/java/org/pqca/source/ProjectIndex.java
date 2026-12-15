package org.pqca.source;

import jakarta.annotation.Nonnull;
import java.nio.file.Path;
import java.util.List;
import java.util.Objects;
import org.pqca.scan.Diagnostic;
import org.pqca.scan.Language;

public record ProjectIndex(@Nonnull Path root, @Nonnull List<ProjectModule> modules,
    @Nonnull List<Diagnostic> diagnostics) {
  public ProjectIndex {
    Objects.requireNonNull(root, "root is null");
    modules = List.copyOf(modules);
    diagnostics = List.copyOf(diagnostics);
  }

  @Nonnull
  public List<ProjectModule> modules(@Nonnull Language language) {
    return modules.stream().filter(m -> m.language() == language).toList();
  }
  public int fileCount() {
    return modules.stream().mapToInt(m -> m.files().size()).sum();
  }
}
