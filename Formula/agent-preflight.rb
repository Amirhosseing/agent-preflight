class AgentPreflight < Formula
  desc "Offline security checks for AI coding agents and MCP servers"
  homepage "https://github.com/Amirhosseing/agent-preflight"
  version "0.2.1"
  license "MIT"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v0.2.1/agent-preflight_0.2.1_darwin_arm64"
      sha256 "29cff9b02732143f70e42066330e406830fbe85d32fb833b1be955c5e290d79c"
    else
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v0.2.1/agent-preflight_0.2.1_darwin_amd64"
      sha256 "1576ecf0618fc6994c4e682d98ff1d96c47f9fc3e6af2cb89ec0be5e840781c6"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v0.2.1/agent-preflight_0.2.1_linux_arm64"
      sha256 "6e0de8221c1b0ee08debbff540686984f11adbbc783520fdd53a4255d24b7b7d"
    else
      url "https://github.com/Amirhosseing/agent-preflight/releases/download/v0.2.1/agent-preflight_0.2.1_linux_amd64"
      sha256 "8723e4c3d1d4cc571932ed32ad7ce7ea65819fc7663e07daf23672a8f37724e8"
    end
  end

  def install
    bin.install Dir["agent-preflight_*"].first => "agent-preflight"
  end

  test do
    assert_match "agent-preflight 0.2.1", shell_output("#{bin}/agent-preflight version")
  end
end
