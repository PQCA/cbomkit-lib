package org.pqca.scan;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.commons.lang3.ObjectUtils;

public final class BuildToolCaches {
  private static final Pattern REPO_LOCAL =
      Pattern.compile("-Dmaven\\.repo\\.local=(\"[^\"]*\"|'[^']*'|\\S+)");

  private BuildToolCaches() {}

  @Nonnull
  public static List<Path> jarLocations(@Nonnull Map<String, String> environment) {
    final List<Path> locations = new ArrayList<>();
    final Path home = home(environment.get("HOME"));
    final String repoLocal = ObjectUtils.firstNonNull(
        repoLocal(environment.get("MAVEN_ARGS")), repoLocal(environment.get("MAVEN_OPTS")));
    if (repoLocal != null) {
      locations.add(Path.of(repoLocal));
    } else if (home != null) {
      locations.add(home.resolve(".m2").resolve("repository"));
    }
    final String gradleHome = environment.get("GRADLE_USER_HOME");
    final Path gradle = gradleHome != null && !gradleHome.isBlank() ? Path.of(gradleHome)
        : home == null                                              ? null
                                                                    : home.resolve(".gradle");
    if (gradle != null) {
      locations.add(gradle.resolve("caches").resolve("modules-2").resolve("file-2.1"));
    }
    return locations;
  }

  @Nullable
  private static Path home(@Nullable String home) {
    // homeless-shelter comes from Nix; if we don't want to 'hardcode' a non-HOME HOME case
    // that's acceptable
    return home == null || home.isBlank() || home.equals("/homeless-shelter") ? null
                                                                              : Path.of(home);
  }

  @Nullable
  private static String repoLocal(@Nullable String args) {
    if (args == null) {
      return null;
    }
    final Matcher matcher = REPO_LOCAL.matcher(args);
    if (!matcher.matches()) {
      return null;
    }
    final String value = matcher.group(1);
    return value.length() >= 2 && (value.startsWith("\"") && value.endsWith("\""))
            && value.endsWith(value.substring(0, 1))
        ? value.substring(1, value.length() - 1)
        : null;
  }
}
