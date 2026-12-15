# CBOMkit-lib

> [!WARNING]
> **CBOMkit-lib is deprecated and no longer maintained.**
> Use [sonar-cryptography-lib](https://github.com/cbomkit/sonar-cryptography/tree/main/sonar-cryptography-lib)
> (`com.ibm:sonar-cryptography-lib`) instead of `org.pqca:cbomkit-lib`.
> The documentation below is kept for historical reference.

The CBOMkit library implements commonly used functions such as indexing and scanning source code for cryptographic assets. Currently we support the programming languages java and python. Per supported language there is an indexer and a scanner. The indexer walks a given directory tree (e.g., a cloned github repo) and identifies the project modules to be scanned. A project module consists of a set of source files that provide some common functionality and that may be published as an individual software package. The scanner scans the idenified project modules and produces a scan result object that contains the resulting CBOM and some scanning statistics.

### Considerations for Java Scanning
The accuracy of the java scanner depends on the availability of build artifacts such dependency jars and compiled class files. Scanning source code only (no classes, no jars) is disabled by default as it provides the least accurate results. Source-only scanning can be enabled via [JavaScannerService.setRequireBuild(false)](src/main/java/org/pqca/scanning/java/JavaScannerService.java#L119). Class files can be provided via [JavaScannerService.addJavaClassDir(String dir)](src/main/java/org/pqca/scanning/java/JavaScannerService.java#L109) which takes a single directory glob pattern; call it once per pattern. Jars can be set via [JavaScannerService.addJavaDependencyJar(String jar)](src/main/java/org/pqca/scanning/java/JavaScannerService.java#L83) which takes a single glob pattern pointing to either a directory or a .jar/.zip file; call it once per pattern. Both methods append to a list and normalize the path to absolute, as required by Sonar.
