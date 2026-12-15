class Pim < Formula
  desc "Finds known vulnerabilities in your projects and ranks which to fix first"
  homepage "https://github.com/Miguel7293/PiM"
  version "1.0.0"
  license "AGPL-3.0-only"

  on_macos do
    depends_on arch: :arm64

    url "https://github.com/Miguel7293/PiM/releases/download/v1.0.0/pim-darwin-arm64"
    sha256 "e5dacaab3f44fec75ea0a22af493ab239718206b7ec640071cb00f1fb06edc75"
  end

  on_linux do
    on_intel do
      url "https://github.com/Miguel7293/PiM/releases/download/v1.0.0/pim-linux-amd64"
      sha256 "ae8cc47f734b1f15d7e2e87ce3e2c5cac47f8f9be72d589310540a1149bbef1e"
    end
    on_arm do
      url "https://github.com/Miguel7293/PiM/releases/download/v1.0.0/pim-linux-arm64"
      sha256 "43f6c1e4510c78ce695166fe26d48c68522008f914e35fd3976255285f62d2ad"
    end
  end

  def install
    bin.install Dir["pim-*"].first => "pim"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/pim version")
  end
end
