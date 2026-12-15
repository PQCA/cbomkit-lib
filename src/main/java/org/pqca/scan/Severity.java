package org.pqca.scan;

public enum Severity {
  /** Expected and/or harmless (informative) */
  INFO,
  /** Indicates a CBOM generated may be incomplete */
  WARNING,
  /** Failure to analyze substantive part (language, module, root) */
  ERROR;

  public boolean atLeast(Severity severity) {
    return compareTo(severity) >= 0;
  }
}
