package org.pqca.scan;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.assertj.core.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class JavaClasspathTest {
  @TempDir Path dir;

  private Path touch(String path) throws IOException {
    final Path file = dir.resolve(path);
    Files.createDirectories(file.getParent());
    Files.writeString(file, "");
    return file;
  }

  @Test
  void resolvesConcreteJarsAndClassDirectories() throws IOException {
    final Path a = touch("libs/a.jar");
    final Path b = touch("libs/nested/b.zip");
    touch("libs/README.txt");
    touch("libs/.hidden/c.jar");
    Files.createDirectories(dir.resolve("app/target/classes/org"));
    Files.createDirectories(dir.resolve("lib/build/classes/java/main"));
    final JavaClasspath.Resolution resolution =
        JavaClasspath.builder().jars(dir.resolve("libs")).classDirectoriesBelow(dir).resolve();
    assertThat(resolution.classpath().jars()).containsExactly(a, b);
    assertThat(resolution.classpath().classDirectories())
        .containsExactlyInAnyOrder(
            dir.resolve("app/target/classes"), dir.resolve("lib/build/classes/java/main"));
    assertThat(resolution.diagnostics()).isEmpty();
  }

  @Test
  void globsAreRelativeToTheirRespectiveRoot() throws IOException {
    final Path a = touch("lib/a.jar");
    assertThat(JavaClasspath.builder().jars(dir, "lib/*.jar").resolve().classpath().jars())
        .containsExactly(a);
  }

  @Test
  void missingLocationsAreReportedInDiagnostics() {
    final JavaClasspath.Resolution resolution = JavaClasspath.builder()
                                                    .optionalJars(dir.resolve("no-m2"))
                                                    .jars(dir.resolve("no-jars"))
                                                    .resolve();
    assertThat(resolution.classpath().isEmpty()).isTrue();
    assertThat(resolution.diagnostics())
        .extracting(Diagnostic::severity)
        .containsExactly(Severity.INFO, Severity.WARNING);
    assertThat(resolution.diagnostics())
        .allMatch(d -> d.kind() == Diagnostic.Kind.CLASSPATH_ROOT_MISSING);
  }

  @Test
  void loneArchivesMayBeRoot() throws IOException {
    final Path a = touch("a.jar");
    assertThat(JavaClasspath.builder().jars(a).resolve().classpath().jars()).containsExactly(a);
  }

  @Test
  void buildToolCachesAreSourcedFromEnvironment() {
    assertThat(BuildToolCaches.jarLocations(Map.of("HOME", "/h")))
        .containsExactly(
            Path.of("/h/.m2/repository"), Path.of("/h/.gradle/caches/modules-2/files-2.1"));
    assertThat(BuildToolCaches.jarLocations(Map.of("HOME", "/h", "MAVEN_OPTS",
                   "-Xmx1g -Dmaven.repo.local=\"/r e p o\"", "GRADLE_USER_HOME", "/g")))
        .containsExactly(Path.of("/r e p o)"));
    assertThat(BuildToolCaches.jarLocations(Map.of("HOME", "/homeless-shelter"))).isEmpty();
    assertThat(BuildToolCaches.jarLocations(Map.of())).isEmpty();
  }
}
