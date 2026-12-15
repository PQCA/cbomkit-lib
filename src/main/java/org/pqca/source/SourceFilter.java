package org.pqca.source;

import jakarta.annotation.Nonnull;
import java.nio.file.FileSystems;
import java.nio.file.Path;
import java.nio.file.PathMatcher;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.function.Predicate;
import java.util.regex.Pattern;

public final class SourceFilter {
  public static final Set<String> DEFAULT_IGNORED_DIRECTORIES =
      Set.of("node_modules", "__pycache__", "venv", "site-packages", "vendor");

  private final boolean includeTests;
  private final Set<String> ignoredDirectories;
  private final List<Predicate<String>> excluding;

  private SourceFilter(Builder builder) {
    this.includeTests = builder.includeTests;
    this.ignoredDirectories = Set.copyOf(builder.ignoredDirectories);
    this.excluding = List.copyOf(builder.excluding);
  }

  @Nonnull
  public static SourceFilter defaults() {
    return builder().build();
  }

  @Nonnull
  public static Builder builder() {
    return new Builder();
  }

  public boolean includesTests() {
    return includeTests;
  }

  public boolean skipsDirectory(@Nonnull Path relativePath) {
    final String name = relativePath.getFileName().toString();
    return name.startsWith(".") || ignoredDirectories.contains(name)
        || matchesExclude(normalizedPathString(relativePath) + "/");
  }

  public boolean excludesFile(@Nonnull Path relativePath) {
    return matchesExclude(normalizedPathString(relativePath));
  }

  private boolean matchesExclude(@Nonnull String path) {
    return excluding.stream().anyMatch(exclude -> exclude.test(path));
  }

  @Nonnull
  static String normalizedPathString(@Nonnull Path relativePath) {
    final List<String> segments = new ArrayList<>();
    for (Path segment : relativePath) {
      segments.add(segment.toString());
    }
    return String.join("/", segments);
  }

  public static final class Builder {
    private boolean includeTests;
    private Set<String> ignoredDirectories = DEFAULT_IGNORED_DIRECTORIES;
    private final List<Predicate<String>> excluding = new ArrayList<>();

    private Builder() {}

    @Nonnull
    public Builder includeTests(boolean includeTests) {
      this.includeTests = includeTests;
      return this;
    }

    @Nonnull
    public Builder ignoredDirectories(Set<String> ignoredDirectories) {
      this.ignoredDirectories = Set.copyOf(ignoredDirectories);
      return this;
    }

    @Nonnull
    public Builder exclude(@Nonnull String pattern) {
      if (pattern.startsWith("glob:")) {
        final PathMatcher matcher = FileSystems.getDefault().getPathMatcher(pattern);
        excluding.add(path -> matcher.matches(Path.of(stripTrailingSlash(path))));
      } else {
        final String regex =
            pattern.startsWith("regex:") ? pattern.substring("regex:".length()) : pattern;
        final Pattern compiled = Pattern.compile(regex);
        excluding.add(path -> compiled.matcher(path).find());
      }
      return this;
    }

    @Nonnull
    public Builder exclude(@Nonnull List<String> patterns) {
      patterns.forEach(this::exclude);
      return this;
    }

    @Nonnull
    public SourceFilter build() {
      return new SourceFilter(this);
    }

    @Nonnull
    private static String stripTrailingSlash(@Nonnull String path) {
      return path.endsWith("/") ? path.substring(0, path.length() - 1) : path;
    }
  }
}
