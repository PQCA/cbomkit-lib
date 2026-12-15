package org.pqca.source;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.*;
import org.pqca.scan.Diagnostic;
import org.pqca.scan.Language;
import org.pqca.scan.Severity;

public final class Indexer {
  private Indexer() {}

  @Nonnull
  public static ProjectIndex index(
      @Nonnull Path root, @Nonnull Set<Language> languages, @Nonnull SourceFilter filter) {
    return index(root, Path.of(""), languages, filter);
  }

  @Nonnull
  public static ProjectIndex index(@Nonnull Path root, @Nonnull Path scope,
      @Nonnull Set<Language> languages, @Nonnull SourceFilter filter) {
    final Path absoluteRoot = root.toAbsolutePath().normalize();
    final Path relativeScope = scope.normalize();
    if (relativeScope.isAbsolute() || relativeScope.startsWith("..")) {
      throw new IllegalArgumentException("Scope must be a path below the root: " + scope);
    }
    final Walk walk = new Walk(absoluteRoot, languages, filter);
    try {
      Files.walkFileTree(absoluteRoot.resolve(relativeScope), Set.of(), Integer.MAX_VALUE, walk);
    } catch (IOException e) {
      // The visitor failing here can only mean the root failed without scanning anything
      walk.diagnostics.add(rootUnreadable(relativeScope, e));
    }
    if (walk.skippedLinks > 0) {
      walk.diagnostics.add(Diagnostic.of(Severity.INFO, Diagnostic.Kind.SYMLINK_SKIPPED, null, null,
          walk.skippedLinks + " symbolic link(s) not followed"));
    }
    final List<ProjectModule> modules = new ArrayList<>();
    for (Language language : languages) {
      modules.addAll(
          assignModules(language, relativeScope, walk.files.getOrDefault(language, List.of()),
              walk.moduleRoots.getOrDefault(language, Map.of())));
    }
    return new ProjectIndex(absoluteRoot, modules, walk.diagnostics);
  }

  @Nonnull
  private static List<ProjectModule> assignModules(@Nonnull Language language, @Nonnull Path scope,
      @Nonnull List<SourceFile> files, @Nonnull Map<Path, String> moduleRoots) {
    final List<Path> deepestFirst = moduleRoots.keySet()
                                        .stream()
                                        .sorted(Comparator.comparingInt(Indexer::depth).reversed())
                                        .toList();
    final Map<Path, List<SourceFile>> byModule = new TreeMap<>();
    for (SourceFile file : files) {
      final Path moduleRoot = deepestFirst.stream()
                                  .filter(candidate -> isWithin(file.path(), candidate))
                                  .findFirst()
                                  .orElse(scope);
      byModule.computeIfAbsent(moduleRoot, unused -> new ArrayList<>()).add(file);
    }
    final List<ProjectModule> modules = new ArrayList<>();
    byModule.forEach((moduleRoot, moduleFiles) -> {
      if (moduleFiles.stream().anyMatch(f -> !f.sonarLanguage().equals("gomod"))) {
        modules.add(new ProjectModule(language, SourceFilter.normalizedPathString(moduleRoot),
            moduleRoot, moduleRoots.get(moduleRoot), moduleFiles));
      }
    });
    return modules;
  }

  private static int depth(@Nonnull Path relative) {
    return relative.toString().isEmpty() ? 0 : relative.getNameCount();
  }

  private static boolean isWithin(@Nonnull Path file, @Nonnull Path directory) {
    return directory.toString().isEmpty() || file.startsWith(directory);
  }

  @Nonnull
  private static Diagnostic rootUnreadable(@Nonnull Path scope, @Nonnull IOException e) {
    return Diagnostic
        .of(Severity.ERROR, Diagnostic.Kind.ROOT_UNREADABLE, null, scope,
            "Cannot read the directory to scan: " + describe(e))
        .withCause(e);
  }

  @Nonnull
  private static String describe(@Nonnull IOException e) {
    if (e instanceof NoSuchFileException) {
      return "no such file or directory";
    } else if (e instanceof AccessDeniedException) {
      return "permission denied";
    }
    return String.valueOf(e.getMessage());
  }

  private static final class Walk implements FileVisitor<Path> {
    private final Path root;
    private final Set<Language> languages;
    private final SourceFilter filter;
    private final Map<Language, List<SourceFile>> files = new EnumMap<>(Language.class);
    private final Map<Language, Map<Path, String>> moduleRoots = new EnumMap<>(Language.class);
    private final List<Diagnostic> diagnostics = new ArrayList<>();
    private final Deque<Directory> directories = new ArrayDeque<>();
    private int skippedLinks;

    private record Directory(Path relative, Set<String> files, Set<String> subdirectories) {}

    private Walk(Path root, Set<Language> languages, SourceFilter filter) {
      this.root = root;
      this.languages = languages;
      this.filter = filter;
    }

    @Override
    @Nonnull
    public FileVisitResult preVisitDirectory(Path dir, @Nonnull BasicFileAttributes attrs) {
      final Path relative = root.relativize(dir);
      final Directory parent = directories.peek();
      if (parent != null) {
        parent.subdirectories().add(dir.getFileName().toString());
        if (filter.skipsDirectory(relative)) {
          return FileVisitResult.CONTINUE;
        }
      }
      directories.push(new Directory(relative, new HashSet<>(), new HashSet<>()));
      return FileVisitResult.CONTINUE;
    }

    @Override
    @Nonnull
    public FileVisitResult visitFile(Path file, @Nonnull BasicFileAttributes attrs) {
      if (attrs.isSymbolicLink()) {
        skippedLinks++;
        return FileVisitResult.CONTINUE;
      } else if (!attrs.isRegularFile()) {
        return FileVisitResult.CONTINUE;
      }
      final String name = file.getFileName().toString();
      final Directory parent = directories.peek();
      if (parent != null) {
        parent.files().add(name);
      }
      final Path relative = root.relativize(file);
      for (Language language : languages) {
        final Optional<String> sonarLanguage = LanguageRules.sonarLanguage(language, name);
        if (sonarLanguage.isEmpty() || filter.excludesFile(relative)
            || (!sonarLanguage.get().equals("gomod") && !filter.includesTests()
                && LanguageRules.isTest(language, relative))) {
          continue;
        }
        files.computeIfAbsent(language, unused -> new ArrayList<>())
            .add(new SourceFile(relative, language, sonarLanguage.get()));
      }
      return FileVisitResult.CONTINUE;
    }

    @Override
    @Nonnull
    public FileVisitResult visitFileFailed(Path file, @Nonnull IOException exc) {
      final Path relative = root.relativize(file);
      if (directories.isEmpty()) {
        diagnostics.add(rootUnreadable(relative, exc));
      } else {
        diagnostics.add(Diagnostic
                .of(Severity.WARNING, Diagnostic.Kind.WALK_ERROR, null, relative,
                    "No scanned: " + describe(exc))
                .withCause(exc));
      }
      return FileVisitResult.CONTINUE;
    }

    @Override
    @Nonnull
    public FileVisitResult postVisitDirectory(@Nonnull Path dir, @Nullable IOException exc) {
      final Directory directory = directories.pop();
      if (exc != null) {
        diagnostics.add(Diagnostic
                .of(Severity.WARNING, Diagnostic.Kind.WALK_ERROR, null, directory.relative(),
                    "Directory listing incomplete: " + describe(exc))
                .withCause(exc));
      }
      for (Language language : languages) {
        LanguageRules.moduleMarker(language, directory.files(), directory.subdirectories())
            .ifPresent(marker
                -> moduleRoots.computeIfAbsent(language, unused -> new LinkedHashMap<>())
                    .put(directory.relative(), marker));
      }
      return FileVisitResult.CONTINUE;
    }
  }
}
