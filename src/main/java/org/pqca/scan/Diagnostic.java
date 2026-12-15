package org.pqca.scan;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.nio.file.Path;
import java.util.Objects;

public record
    Diagnostic(@Nonnull Severity severity, @Nonnull Kind kind, @Nullable Language language,
        @Nullable Path path, @Nonnull String message, @Nullable Throwable cause) {
  public enum Kind {
    ROOT_UNREADABLE,
    WALK_ERROR,
    SYMLINK_SKIPPED,
    CLASSPATH_ROOT_MISSING,
    CLASSPATH_UNREADABLE,
    NO_BUILD_ARTIFACTS,
    FILE_UNREADABLE,
    PARSE_FAILED,
    CHECK_FAILED,
    MODULE_SCAN_FAILED,
    SCANNER_SETUP_FAILED
  }

  public Diagnostic {
    Objects.requireNonNull(severity, "severity is null");
    Objects.requireNonNull(kind, "kind is null");
    Objects.requireNonNull(message, "message is null");
  }

  @Nonnull
  public static Diagnostic of(@Nonnull Severity severity, @Nonnull Kind kind,
      @Nullable Language language, @Nullable Path path, @Nonnull String message) {
    return new Diagnostic(severity, kind, language, path, message, null);
  }

  @Nonnull
  public Diagnostic withCause(@Nonnull Throwable cause) {
    return new Diagnostic(severity, kind, language, path, message, cause);
  }

  @Nonnull
  public String describe() {
    final StringBuilder builder = new StringBuilder().append(severity).append(' ').append(kind);
    if (language != null) {
      builder.append(" [").append(language).append("]");
    }
    if (path != null) {
      builder.append(" ").append(path);
    }
    builder.append(": ").append(message);
    if (cause != null && cause.getMessage() != null && !message.contains(cause.getMessage())) {
      builder.append(" (").append(cause.getMessage()).append(")");
    }
    return builder.toString();
  }
}
