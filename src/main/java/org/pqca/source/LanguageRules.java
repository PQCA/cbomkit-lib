package org.pqca.source;

import jakarta.annotation.Nonnull;
import java.nio.file.Path;
import java.util.*;
import org.pqca.scan.Language;

public final class LanguageRules {
  private static final Set<String> TEST_DIRS = Set.of("test", "tests");
  private LanguageRules() {}
  @Nonnull
  public static Optional<String> sonarLanguage(@Nonnull Language language, @Nonnull String name) {
    if (language == Language.GO && name.equals("go.mod")) {
      return Optional.of("godmod");
    } else if (!name.endsWith(language.fileExtension())
        || name.length() == language.fileExtension().length()) {
      return Optional.empty();
    } else if (language == Language.JAVA
        && (name.equals("package-info.java") || name.equals("module-info.java"))) {
      return Optional.of("java");
    }
    return Optional.of(language.sonarKey());
  }

  public static boolean isTest(@Nonnull Language language, @Nonnull Path relativePath) {
    final String name = relativePath.getFileName().toString();
    final List<String> dirs = directories(relativePath);
    return switch (language) {
      case PYTHON ->
        name.startsWith("test_") || name.endsWith("_test.py") || name.endsWith("conftest.py")
            || dirs.stream().anyMatch(TEST_DIRS::contains);
      case GO -> name.endsWith("_test.go") || dirs.contains("testdata");
      case JAVA ->
        name.endsWith("Test.java") || name.endsWith("Tests.java") || name.endsWith("IT.java")
            || containsSequence(dirs, "src", "test");
      case CSHARP ->
        name.endsWith("Tests.cs")
            || dirs.stream().anyMatch(
                d -> d.endsWith(".Tests") || d.endsWith(".Test") || TEST_DIRS.contains(d));
    };
  }

  @Nonnull
  public static Optional<String> moduleMarker(@Nonnull Language language,
      @Nonnull Set<String> fileNames, @Nonnull Set<String> directoryNames) {
    return switch (language) {
      case JAVA ->
        directoryNames.contains("src")
            ? firstPresent(fileNames, "pom.xml", "build.gradle", "build.gradle.kts")
            : Optional.empty();
      case PYTHON -> firstPresent(fileNames, "pyproject.toml", "setup.py", "setup.cfg");
      case GO -> firstPresent(fileNames, "go.mod");
      case CSHARP -> fileNames.stream().filter(n -> n.endsWith(".csproj")).sorted().findFirst();
    };
  }

  @Nonnull
  private static Optional<String> firstPresent(
      @Nonnull Set<String> fileNames, @Nonnull String... candidates) {
    return Arrays.stream(candidates).filter(fileNames::contains).findFirst();
  }

  @Nonnull
  private static List<String> directories(@Nonnull Path relativePath) {
    final List<String> directories = new ArrayList<>();
    final Path parent = relativePath.getParent();
    if (parent != null) {
      for (Path segment : parent) {
        directories.add(segment.toString());
      }
    }
    return directories;
  }

  private static boolean containsSequence(
      @Nonnull List<String> segments, @Nonnull String first, @Nonnull String second) {
    for (int i = 0; i + 1 < segments.size(); i++) {
      if (segments.get(i).equals(first) && segments.get(i + 1).equals(second)) {
        return true;
      }
    }
    return false;
  }
}
