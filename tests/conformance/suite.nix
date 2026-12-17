# The conformance suite of the OpenID Foundation, from its source (QA-5, QA-16).
#
# The commit, the hash of the source and the hash of the Maven dependencies are exact. Thus the
# build is the same on each machine, if the dependencies contain no checksum file (refer to
# `mvnFetchExtraArgs`). Only the two fixed-output derivations use the network.
# A new commit must be 14 days old or more (DEP-3). After a change of the commit, make `mvnHash`
# empty, build the shell, and write the hash that Nix shows.
{
  maven,
  jdk21_headless,
  fetchFromGitLab,
}:
maven.buildMavenPackage {
  pname = "openid-conformance-suite";
  # The tag release-v5.3.5, from 2026-11-24.
  version = "5.3.5";

  src = fetchFromGitLab {
    owner = "openid";
    repo = "conformance-suite";
    rev = "246b2c14b8562012b02d0ac462d667fe49e1a937";
    hash = "sha256-YRSA0YtDHlgHLHTNKkips1I5S71CrUBmkk1gQWknncY=";
  };

  # The first lines of the patch give its reason.
  patches = [ ./pkce.patch ];

  mvnJdk = jdk21_headless;
  mvnHash = "sha256-AKL468WmQuqSIilWSpm7Ntjd7Ksh2528YScwkyyAd6k=";
  # Maven writes the .md5 and .sha1 files from the headers of the HTTP response. If a response does
  # not have these headers, Maven fetches the .sha1 file and writes no .md5 file. The headers are
  # not the same in each download, thus the hash was different on GitHub. Maven does not use these
  # files offline. `mvnHash` includes the content of each jar and each pom.
  mvnFetchExtraArgs.postInstall = ''
    find $out -type f \( -name '*.md5' -o -name '*.sha1' \) -delete
  '';
  # We do not run the tests and the style checks of the suite itself. The source has no Git
  # directory, thus the plugin that reads the commit is off.
  mvnParameters = "-Dmaven.test.skip -Dpmd.skip -Dcheckstyle.skip -Dmaven.gitcommitid.skip=true";

  installPhase = ''
    runHook preInstall
    install -Dm644 target/fapi-test-suite.jar $out/share/fapi-test-suite.jar
    runHook postInstall
  '';

  meta.description = "The conformance suite of the OpenID Foundation, with the PKCE patch of pqauth";
}
