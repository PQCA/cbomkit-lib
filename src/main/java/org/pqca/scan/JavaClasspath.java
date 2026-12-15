package org.pqca.scan;

import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.*;

public record JavaClasspath(@Nonnull List<Path> jars, @Nonnull List<Path> classDirectories) {
  public static final JavaClasspath EMPTY = new JavaClasspath(List.of(), List.of());

  public JavaClasspath {
    jars = List.copyOf(jars);
    classDirectories = List.copyOf(classDirectories);
  }

  public boolean isEmpty() {
    return jars.isEmpty() && classDirectories.isEmpty();
  }

  @Nonnull
  public static Builder builder() {
    return new Builder();
  }

  public record
      Resolution(@Nonnull JavaClasspath classpath, @Nonnull List<Diagnostic> diagnostics) {
    public Resolution {
      Objects.requireNonNull(classpath, "classpath is null");
      diagnostics = List.copyOf(diagnostics);
    }
  }

  public static class Builder {
    private record Source(Path root, PathMatcher jarMatcher, boolean optional, boolean classes) {}

    private static final PathMatcher KNOWN_ARCHIVES =
        FileSystems.getDefault().getPathMatcher("glob:**/*.{jar,zip}");

    private final List<Source> sources = new ArrayList<>();

    private Builder() {}

    @Nonnull
    public Builder jars(@Nonnull Path root) {
      sources.add(new Source(root, KNOWN_ARCHIVES, false, false));
      return this;
    }

    @Nonnull
    public Builder optionalJars(@Nonnull Path root) {
      sources.add(new Source(root, KNOWN_ARCHIVES, true, false));
      return this;
    }

    @Nonnull
    public Builder jars(@Nonnull Path root, @Nonnull String glob) {
      sources.add(
          new Source(root, FileSystems.getDefault().getPathMatcher("glob:" + glob), false, false));
      return this;
    }

    @Nonnull
    public Builder classDirectoriesBelow(@Nonnull Path root) {
      sources.add(new Source(root, KNOWN_ARCHIVES, true, true));
      return this;
    }

    @Nonnull
    public Resolution resolve() {
      final Set<Path> jars = new LinkedHashSet<>();
      final Set<Path> classDirs = new LinkedHashSet<>();
      final List<Diagnostic> diagnostics = new ArrayList<>();
      for (Source source : sources) {
        final Path root = source.root().toAbsolutePath();
        final List<Path> found = new ArrayList<>();
        try {
          Files.walkFileTree(root, Set.of(), Integer.MAX_VALUE, new SimpleFileVisitor<Path>() {
            @Override
            @Nonnull
            public FileVisitResult preVisitDirectory(
                @Nonnull Path dir, @Nonnull BasicFileAttributes attrs) {
              if (source.classes() && isClassDirectory(dir)) {
                found.add(dir);
                return FileVisitResult.SKIP_SUBTREE;
              }
              final String name = dir.getFileName().toString();
              return !dir.equals(root) && name.startsWith(".") ? FileVisitResult.SKIP_SUBTREE
                                                               : FileVisitResult.CONTINUE;
            }
            @Override
            @Nonnull
            public FileVisitResult visitFile(
                @Nonnull Path file, @Nonnull BasicFileAttributes attrs) {
              if (!source.classes() && attrs.isRegularFile() && matches(source, root, file)) {
                found.add(file);
              }
              return FileVisitResult.CONTINUE;
            }

            @Override
            @Nonnull
            public FileVisitResult visitFileFailed(@Nonnull Path file, @Nonnull IOException e) {
              if (file.equals(root)) {
                diagnostics.add(missingRoot(source, root, e));
              } else {
                diagnostics.add(Diagnostic
                        .of(Severity.WARNING, Diagnostic.Kind.CLASSPATH_UNREADABLE, Language.JAVA,
                            file, "Java dependency location not readable")
                        .withCause(e));
              }
              return FileVisitResult.CONTINUE;
            }
          });
        } catch (IOException e) {
          diagnostics.add(missingRoot(source, root, e));
        }
        found.sort(null);
        (source.classes() ? classDirs : jars).addAll(found);
      }
      return new Resolution(
          new JavaClasspath(List.copyOf(jars), List.copyOf(classDirs)), diagnostics);
    }

    private static boolean matches(Source source, Path root, Path file) {
      final Path relative = root.equals(file) ? file.getFileName() : root.relativize(file);
      return source.jarMatcher() == KNOWN_ARCHIVES ? KNOWN_ARCHIVES.matches(file)
                                                   : source.jarMatcher().matches(relative);
    }

    private static boolean isClassDirectory(Path dir) {
      final Path name = dir.getFileName();
      final Path parent = dir.getParent();
      if (name == null || parent == null || parent.getFileName() == null) {
        return false;
      }
      // Maven: target/classes; Gradle: build/classes/<java|kotlin|...>/main
      if (name.toString().endsWith("classes") && parent.getFileName().toString().equals("target")) {
        return true;
      }
      final Path classes = parent.getParent();
      final Path build = classes == null ? null : classes.getParent();
      return name.toString().equals("main") && classes != null
          && classes.getFileName().toString().equals("classes") && build.getFileName() != null
          && build.getFileName().toString().equals("build");
    }

    private static Diagnostic missingRoot(Source source, Path root, IOException e) {
      final boolean missingFile = e instanceof NoSuchFileException;
      final String reason = missingFile        ? "does not exist"
          : e instanceof AccessDeniedException ? "is not readable"
                                               : String.valueOf(e.getMessage());
      return Diagnostic
          .of(source.optional() && missingFile ? Severity.INFO : Severity.WARNING,
              Diagnostic.Kind.CLASSPATH_ROOT_MISSING, Language.JAVA, root,
              "Java dependency location " + reason)
          .withCause(e);
    }
  }
}
