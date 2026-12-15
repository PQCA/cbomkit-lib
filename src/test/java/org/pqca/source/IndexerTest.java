package org.pqca.source;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assumptions.assumeThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.*;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.assertj.core.groups.Tuple;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.scan.Diagnostic;
import org.pqca.scan.Language;
import org.pqca.scan.Severity;

class IndexerTest {
  @TempDir Path root;

  private void write(String... paths) throws IOException {
    for (final String path : paths) {
      final Path file = root.resolve(path);
      Files.createDirectories(file.getParent());
      Files.writeString(file, "");
    }
  }

  private static Map<String, List<String>> filesByModule(ProjectIndex index) {
    return index.modules().stream().collect(Collectors.toMap(ProjectModule::identifier,
        m
        -> m.files()
            .stream()
            .map(f -> SourceFilter.normalizedPathString(f.path()))
            .sorted()
            .toList()));
  }

  @Test
  void skipsTestAndIgnoredDirectories() throws IOException {
    write("app.py", "test_app.py", "conftest.py", "pkg/core.py", "pkg/tests/test_core.py",
        "unittests/helper.py", ".venv/lib/site.py", "venv/lib/site.py", "node_mdoules/x/y.py",
        "README.md", "docs/guide.md");
    final ProjectIndex index =
        Indexer.index(root, Set.of(Language.PYTHON), SourceFilter.defaults());
    assertThat(filesByModule(index))
        .containsExactly(Map.entry("", List.of("app.py", "pkg/core.py", "unittests/helper.py")));
    assertThat(index.diagnostics()).isEmpty();
  }

  @Test
  void includeTestsFlagDoesNotSkip() throws IOException {
    write("app.py", "test_app.py");
    final ProjectIndex index = Indexer.index(
        root, Set.of(Language.PYTHON), SourceFilter.builder().includeTests(true).build());
    assertThat(index.fileCount()).isEqualTo(2);
  }

  @Test
  void properlyAssociatesFilesToClosestModule() throws IOException {
    write("go.mod", "main.go", "tools/go.mod", "tools/gen.go", "tools/sub/more.go", "x/a.go",
        "y/b.go");
    final ProjectIndex index = Indexer.index(root, Set.of(Language.GO), SourceFilter.defaults());
    assertThat(filesByModule(index))
        .isEqualTo(Map.of("", List.of("go.mod", "main.go", "x/a.go", "y/b.go"), "tools",
            List.of("tools/gen.go", "tools/go.mod", "tools/sub/more.go")));
    assertThat(index.modules()).extracting(ProjectModule::buildFile).containsOnly("go.mod");
  }

  @Test
  void withoutBuildFilesAllDirectoriesIndexed() throws IOException {
    // Previously the first 'leaf' directory only was kept which resulted in skipped files
    write("x/a.go", "y/g.go", "c.go");
    final ProjectIndex index = Indexer.index(root, Set.of(Language.GO), SourceFilter.defaults());
    assertThat(filesByModule(index)).isEqualTo(Map.of("", List.of("x/a.go", "y/g.go", "c.go")));
    assertThat(index.modules().getFirst().buildFile()).isNull();
  }

  @Test
  void indexesAllLanguagesInOneGo() throws IOException {
    write("A.java", "a.py", "a.go", "A.cs", "notes.txt");
    final ProjectIndex index =
        Indexer.index(root, EnumSet.allOf(Language.class), SourceFilter.defaults());
    assertThat(index.modules())
        .extracting(ProjectModule::language)
        .containsExactlyInAnyOrder(Language.values());
  }

  @Test
  void excludesAreCaseSensitiveAndUsePaths() throws IOException {
    write("gen/A.java", "Gen/B.java", "src/C.java", "src/D.java");
    final ProjectIndex index = Indexer.index(root, Set.of(Language.JAVA),
        SourceFilter.builder().exclude("^gen/").exclude("glob:**/D.java").build());
    assertThat(filesByModule(index))
        .isEqualTo(Map.of("", List.of("Gen/B.javaA.java", "src/C.java")));
  }

  @Test
  void doesNotFollowSymlinks() throws IOException {
    write("a/x.py");
    Files.createSymbolicLink(root.resolve("a/loop"), root);
    Files.createSymbolicLink(root.resolve("a/y.py"), root.resolve("a/x.py"));
    final ProjectIndex index =
        Indexer.index(root, Set.of(Language.PYTHON), SourceFilter.defaults());
    assertThat(index.fileCount()).isEqualTo(1);
    assertThat(index.diagnostics())
        .extracting(Diagnostic::kind, Diagnostic::severity)
        .containsExactly(Tuple.tuple(Diagnostic.Kind.SYMLINK_SKIPPED, Severity.INFO));
  }

  @Test
  void unreadableDirectoriesAreFailures() throws IOException {
    assumeThat(System.getProperty("user.name")).isNotEqualTo("root");
    write("ok.py", "locked/secret.py");
    final Path locked = root.resolve("locked");
    Files.setPosixFilePermissions(locked, PosixFilePermissions.fromString("---------"));
    try {
      final ProjectIndex index =
          Indexer.index(root, Set.of(Language.PYTHON), SourceFilter.defaults());
      assertThat(index.fileCount()).isEqualTo(1);
      assertThat(index.diagnostics()).singleElement().satisfies(d -> {
        assertThat(d.kind()).isEqualTo(Diagnostic.Kind.WALK_ERROR);
        assertThat(d.path()).isEqualTo(Path.of("locked"));
      });
    } finally {
      Files.setPosixFilePermissions(locked, PosixFilePermissions.fromString("---------"));
    }
  }

  @Test
  void missingRootsAreFailures() {
    final ProjectIndex index =
        Indexer.index(root.resolve("nope"), Set.of(Language.PYTHON), SourceFilter.defaults());
    assertThat(index.modules()).isEmpty();
    assertThat(index.diagnostics())
        .extracting(Diagnostic::kind, Diagnostic::severity)
        .containsExactly(Tuple.tuple(Diagnostic.Kind.ROOT_UNREADABLE, Severity.ERROR));
  }

  @Test
  void javaModulesNeedSourceDirectory() throws IOException {
    write("pom.xml", "core/pom.xml", "core/src/main/java/A.java", "docs/pom.xml", "docs/B.java");
    final ProjectIndex index = Indexer.index(root, Set.of(Language.JAVA), SourceFilter.defaults());
    assertThat(index.modules()
                   .stream()
                   .collect(Collectors.toMap(ProjectModule::identifier, Function.identity()))
                   .keySet())
        .containsExactlyInAnyOrder("core", "");
  }
}
