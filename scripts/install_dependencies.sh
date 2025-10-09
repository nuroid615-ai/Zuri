#!/bin/bash

# Advanced Bug Bounty Hunting System - Dependency Installation Script
# This script installs all required dependencies for the enhanced system

set -e

echo "🚀 Installing Advanced Bug Bounty Hunting System Dependencies"
echo "=============================================================="

# Update system packages
echo "📦 Updating system packages..."
sudo apt-get update -y

# Install system dependencies
echo "🔧 Installing system dependencies..."
sudo apt-get install -y \
    python3 \
    python3-pip \
    python3-venv \
    git \
    curl \
    wget \
    unzip \
    build-essential \
    libssl-dev \
    libffi-dev \
    python3-dev \
    nodejs \
    npm \
    golang-go \
    nmap \
    masscan \
    dnsutils \
    whois \
    jq

# Create virtual environment
echo "🐍 Creating Python virtual environment..."
python3 -m venv venv
source venv/bin/activate

# Upgrade pip
echo "⬆️  Upgrading pip..."
pip install --upgrade pip

# Install Python dependencies
echo "📚 Installing Python dependencies..."
pip install \
    aiohttp \
    asyncio \
    requests \
    beautifulsoup4 \
    lxml \
    dnspython \
    python-whois \
    js2py \
    pyyaml \
    nltk \
    textblob \
    spacy \
    transformers \
    torch \
    scikit-learn \
    numpy \
    pandas \
    matplotlib \
    seaborn \
    plotly \
    jupyter \
    notebook

# Install spaCy English model
echo "🌐 Installing spaCy English model..."
python -m spacy download en_core_web_sm

# Download NLTK data
echo "📖 Downloading NLTK data..."
python -c "import nltk; nltk.download('punkt'); nltk.download('vader_lexicon'); nltk.download('stopwords')"

# Install Go-based security tools
echo "🔨 Installing Go-based security tools..."

# Set Go environment
export GOPATH=$HOME/go
export PATH=$PATH:$GOPATH/bin

# Create Go workspace
mkdir -p $GOPATH/bin

# Install ProjectDiscovery tools
echo "🔍 Installing ProjectDiscovery tools..."
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install -v github.com/projectdiscovery/notify/cmd/notify@latest

# Install other reconnaissance tools
echo "🕵️  Installing reconnaissance tools..."
go install -v github.com/owasp-amass/amass/v4/...@master
go install -v github.com/tomnomnom/assetfinder@latest
go install -v github.com/tomnomnom/waybackurls@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest
go install -v github.com/tomnomnom/httprobe@latest
go install -v github.com/tomnomnom/meg@latest
go install -v github.com/tomnomnom/gf@latest
go install -v github.com/tomnomnom/anew@latest

# Install web application testing tools
echo "🌐 Installing web application testing tools..."
go install -v github.com/ffuf/ffuf/v2@latest
go install -v github.com/OJ/gobuster/v3@latest
go install -v github.com/jaeles-project/jaeles@latest
go install -v github.com/dwisiswant0/crlfuzz/cmd/crlfuzz@latest
go install -v github.com/hahwul/dalfox/v2@latest
go install -v github.com/assetnote/kiterunner@latest

# Install additional security tools
echo "🛡️  Installing additional security tools..."
go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest
go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-server@latest
go install -v github.com/hakluke/hakrawler@latest
go install -v github.com/hakluke/hakrevdns@latest
go install -v github.com/hakluke/haklistgen@latest

# Install Node.js based tools
echo "📦 Installing Node.js based tools..."
sudo npm install -g \
    retire \
    eslint \
    jshint \
    lighthouse \
    @angular/cli \
    create-react-app

# Install additional Python security tools
echo "🐍 Installing additional Python security tools..."
pip install \
    sqlmap \
    wpscan \
    dirsearch \
    sublist3r \
    theHarvester \
    shodan \
    censys \
    virustotal-api \
    securitytrails \
    builtwith \
    python-nmap \
    scapy \
    impacket \
    pycryptodome \
    cryptography \
    paramiko \
    fabric \
    ansible

# Create directories for tools and wordlists
echo "📁 Creating directories..."
mkdir -p ~/tools
mkdir -p ~/wordlists
mkdir -p ~/payloads

# Download popular wordlists
echo "📝 Downloading wordlists..."
cd ~/wordlists

# SecLists
if [ ! -d "SecLists" ]; then
    git clone https://github.com/danielmiessler/SecLists.git
fi

# FuzzDB
if [ ! -d "fuzzdb" ]; then
    git clone https://github.com/fuzzdb-project/fuzzdb.git
fi

# PayloadsAllTheThings
if [ ! -d "PayloadsAllTheThings" ]; then
    git clone https://github.com/swisskyrepo/PayloadsAllTheThings.git
fi

# Download GF patterns
echo "🔍 Installing GF patterns..."
cd ~/tools
if [ ! -d "Gf-Patterns" ]; then
    git clone https://github.com/1ndianl33t/Gf-Patterns.git
    mkdir -p ~/.gf
    cp Gf-Patterns/*.json ~/.gf/
fi

# Install additional patterns
if [ ! -d "gf-patterns" ]; then
    git clone https://github.com/tomnomnom/gf-patterns.git
    cp gf-patterns/*.json ~/.gf/
fi

# Set up Nuclei templates
echo "🧬 Setting up Nuclei templates..."
nuclei -update-templates

# Create configuration files
echo "⚙️  Creating configuration files..."
cd ~/

# Create subfinder config
mkdir -p ~/.config/subfinder
cat > ~/.config/subfinder/provider-config.yaml << 'EOF'
# Subfinder configuration file
# Add your API keys here for better results

# virustotal: ["your-virustotal-api-key"]
# passivetotal: ["your-passivetotal-api-key"]
# securitytrails: ["your-securitytrails-api-key"]
# shodan: ["your-shodan-api-key"]
# censys: ["your-censys-api-id:your-censys-api-secret"]
# fofa: ["your-fofa-email:your-fofa-key"]
# spyse: ["your-spyse-api-token"]
# recon: ["your-recon-api-key"]
# threatbook: ["your-threatbook-api-key"]
# riskiq: ["your-riskiq-api-key"]
# hunter: ["your-hunter-api-key"]
EOF

# Create amass config
mkdir -p ~/.config/amass
cat > ~/.config/amass/config.ini << 'EOF'
# Amass configuration file
# Add your API keys here for better results

[data_sources]
# minimum_ttl = 1440 ; One day

[data_sources.AlienVault]
[data_sources.Ask]
[data_sources.Baidu]
[data_sources.Bing]
[data_sources.BufferOver]
[data_sources.CIRCL]
[data_sources.CommonCrawl]
[data_sources.DNSDB]
[data_sources.DNSDumpster]
[data_sources.DNSTable]
[data_sources.DuckDuckGo]
[data_sources.Exalead]
[data_sources.FindSubDomains]
[data_sources.Google]
[data_sources.HackerTarget]
[data_sources.IPv4Info]
[data_sources.Netcraft]
[data_sources.PTRArchive]
[data_sources.Riddler]
[data_sources.SiteDossier]
[data_sources.ThreatCrowd]
[data_sources.VirusTotal]
[data_sources.Yahoo]
[data_sources.Yandex]

# [data_sources.Censys]
# ttl = 4320
# credentials_file = /path/to/censys/credentials/file

# [data_sources.Shodan]
# ttl = 4320
# credentials_file = /path/to/shodan/credentials/file
EOF

# Install Burp Suite Community (if not already installed)
echo "🔥 Checking for Burp Suite..."
if ! command -v burpsuite &> /dev/null; then
    echo "📥 Downloading Burp Suite Community Edition..."
    cd ~/tools
    wget "https://portswigger.net/burp/releases/download?product=community&version=2023.10.3.7&type=Linux" -O burpsuite_community_linux.sh
    chmod +x burpsuite_community_linux.sh
    echo "ℹ️  Burp Suite downloaded. Run ./burpsuite_community_linux.sh to install."
fi

# Set up environment variables
echo "🌍 Setting up environment variables..."
cat >> ~/.bashrc << 'EOF'

# Bug Bounty Hunting Environment
export GOPATH=$HOME/go
export PATH=$PATH:$GOPATH/bin
export PATH=$PATH:$HOME/tools
export WORDLISTS=$HOME/wordlists
export PAYLOADS=$HOME/payloads

# Aliases for common tools
alias nuclei-scan='nuclei -t ~/nuclei-templates/'
alias subfinder-scan='subfinder -silent'
alias httpx-scan='httpx -silent'
alias nmap-scan='nmap -sS -sV -O'
alias gobuster-scan='gobuster dir -w $WORDLISTS/SecLists/Discovery/Web-Content/common.txt'
alias ffuf-scan='ffuf -w $WORDLISTS/SecLists/Discovery/Web-Content/common.txt'

# Bug bounty hunting functions
bug-recon() {
    echo "🔍 Starting reconnaissance for $1"
    subfinder -d $1 -silent | httpx -silent | tee subdomains.txt
    nuclei -l subdomains.txt -t ~/nuclei-templates/
}

bug-scan() {
    echo "🔬 Starting vulnerability scan for $1"
    nmap -sS -sV -O $1
    nuclei -u $1 -t ~/nuclei-templates/
}
EOF

# Create a comprehensive bug bounty toolkit script
echo "🛠️  Creating bug bounty toolkit script..."
cat > ~/tools/bug-bounty-toolkit.sh << 'EOF'
#!/bin/bash

# Comprehensive Bug Bounty Toolkit
# Usage: ./bug-bounty-toolkit.sh <domain>

if [ $# -eq 0 ]; then
    echo "Usage: $0 <domain>"
    exit 1
fi

DOMAIN=$1
OUTPUT_DIR="bug_bounty_$DOMAIN_$(date +%Y%m%d_%H%M%S)"

echo "🎯 Starting comprehensive bug bounty assessment for $DOMAIN"
echo "📁 Output directory: $OUTPUT_DIR"

mkdir -p $OUTPUT_DIR
cd $OUTPUT_DIR

# Subdomain enumeration
echo "🔍 Phase 1: Subdomain Enumeration"
subfinder -d $DOMAIN -silent -o subdomains_subfinder.txt
assetfinder --subs-only $DOMAIN > subdomains_assetfinder.txt
amass enum -passive -d $DOMAIN -o subdomains_amass.txt
cat subdomains_*.txt | sort -u > all_subdomains.txt

# Live subdomain detection
echo "🌐 Phase 2: Live Subdomain Detection"
cat all_subdomains.txt | httpx -silent -o live_subdomains.txt

# Port scanning
echo "🔍 Phase 3: Port Scanning"
naabu -list live_subdomains.txt -silent -o open_ports.txt

# Web technology detection
echo "🔬 Phase 4: Technology Detection"
cat live_subdomains.txt | httpx -silent -tech-detect -o tech_detection.txt

# Directory and file discovery
echo "📂 Phase 5: Directory Discovery"
cat live_subdomains.txt | while read url; do
    echo "Scanning $url"
    ffuf -w $WORDLISTS/SecLists/Discovery/Web-Content/common.txt -u $url/FUZZ -mc 200,301,302,403 -o ffuf_$url.json -of json -s
done

# Vulnerability scanning with Nuclei
echo "🚨 Phase 6: Vulnerability Scanning"
nuclei -l live_subdomains.txt -t ~/nuclei-templates/ -o nuclei_results.txt

# JavaScript analysis
echo "📜 Phase 7: JavaScript Analysis"
cat live_subdomains.txt | katana -silent -js-crawl -o js_files.txt
cat js_files.txt | grep -E "\.js$" | httpx -silent -mc 200 -o live_js_files.txt

# Parameter discovery
echo "🔍 Phase 8: Parameter Discovery"
cat live_subdomains.txt | waybackurls | grep "?" | cut -d "?" -f 2 | cut -d "&" -f 1 | cut -d "=" -f 1 | sort -u > parameters.txt

# Generate summary report
echo "📊 Generating Summary Report"
cat > summary_report.txt << EOL
Bug Bounty Assessment Summary for $DOMAIN
==========================================
Date: $(date)

Subdomains Found: $(wc -l < all_subdomains.txt)
Live Subdomains: $(wc -l < live_subdomains.txt)
Open Ports: $(wc -l < open_ports.txt)
JavaScript Files: $(wc -l < live_js_files.txt)
Parameters Found: $(wc -l < parameters.txt)
Nuclei Findings: $(wc -l < nuclei_results.txt)

Top Findings:
$(head -10 nuclei_results.txt)

EOL

echo "✅ Assessment completed! Results saved in $OUTPUT_DIR"
echo "📊 Summary report: $OUTPUT_DIR/summary_report.txt"
EOF

chmod +x ~/tools/bug-bounty-toolkit.sh

# Final setup
echo "🔧 Final setup..."
source ~/.bashrc

# Create desktop shortcut for the system
echo "🖥️  Creating desktop shortcut..."
cat > ~/Desktop/Advanced-Bug-Bounty-System.desktop << 'EOF'
[Desktop Entry]
Version=1.0
Type=Application
Name=Advanced Bug Bounty System
Comment=Launch the Advanced Bug Bounty Hunting System
Exec=gnome-terminal -- bash -c "cd ~/Napa && python3 core/orchestrator.py --help; exec bash"
Icon=applications-security
Terminal=true
Categories=Security;Development;
EOF

chmod +x ~/Desktop/Advanced-Bug-Bounty-System.desktop

echo ""
echo "🎉 INSTALLATION COMPLETED SUCCESSFULLY!"
echo "========================================"
echo ""
echo "📋 What was installed:"
echo "   ✅ Python dependencies (aiohttp, requests, beautifulsoup4, etc.)"
echo "   ✅ AI/ML libraries (transformers, spacy, nltk, textblob)"
echo "   ✅ Go-based security tools (nuclei, subfinder, httpx, etc.)"
echo "   ✅ Node.js security tools (retire, eslint, etc.)"
echo "   ✅ Wordlists (SecLists, FuzzDB, PayloadsAllTheThings)"
echo "   ✅ Configuration files for tools"
echo "   ✅ Bug bounty toolkit script"
echo ""
echo "🚀 Quick Start:"
echo "   1. Activate virtual environment: source venv/bin/activate"
echo "   2. Run advanced bug bounty hunt: python3 core/orchestrator.py --targets example.com --mode advanced-hunt"
echo "   3. Use toolkit script: ~/tools/bug-bounty-toolkit.sh example.com"
echo ""
echo "⚙️  Configuration:"
echo "   • Add API keys to ~/.config/subfinder/provider-config.yaml"
echo "   • Add API keys to ~/.config/amass/config.ini"
echo "   • Customize wordlists in ~/wordlists/"
echo ""
echo "📚 Resources:"
echo "   • Wordlists: ~/wordlists/"
echo "   • Tools: ~/tools/"
echo "   • Payloads: ~/payloads/"
echo ""
echo "🔥 The system is now ready for professional bug bounty hunting!"
echo "   Happy hunting! 🎯"
EOF