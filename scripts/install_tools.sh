#!/bin/bash
# Comprehensive Security Tools Installation Script
# Installs all necessary tools for autonomous penetration testing

echo "🚀 Starting comprehensive security tools installation..."

# Update system
echo "📦 Updating system packages..."
sudo apt-get update -qq

# Install basic dependencies
echo "🔧 Installing basic dependencies..."
sudo apt-get install -y curl wget git unzip build-essential python3-pip

# Install traditional security tools
echo "🛡️ Installing traditional security tools..."
sudo apt-get install -y nmap masscan gobuster nikto dirb || echo "Some tools may not be available in repositories"
sudo apt-get install -y sqlmap hydra john hashcat || echo "Some tools may not be available in repositories"
sudo apt-get install -y dnsutils whois netcat-openbsd
sudo apt-get install -y whatweb dnsrecon fierce theharvester || echo "Additional tools installation attempted"

# Install WPScan via gem if not available via apt
if ! command -v wpscan &> /dev/null; then
    echo "Installing WPScan via gem..."
    sudo apt-get install -y ruby ruby-dev
    sudo gem install wpscan || echo "WPScan installation failed"
fi

# Install additional critical tools
echo "🔧 Installing additional critical security tools..."

# Install FFUF (if not installed via Go later)
if ! command -v ffuf &> /dev/null; then
    echo "Installing FFUF..."
    wget -q https://github.com/ffuf/ffuf/releases/download/v2.1.0/ffuf_2.1.0_linux_amd64.tar.gz
    tar -xzf ffuf_2.1.0_linux_amd64.tar.gz
    sudo mv ffuf /usr/local/bin/
    rm ffuf_2.1.0_linux_amd64.tar.gz
fi

# Install DNSRecon if not available
if ! command -v dnsrecon &> /dev/null; then
    echo "Installing DNSRecon..."
    git clone https://github.com/darkoperator/dnsrecon.git /tmp/dnsrecon
    cd /tmp/dnsrecon
    sudo python3 setup.py install || pip3 install -r requirements.txt
    sudo ln -sf /tmp/dnsrecon/dnsrecon.py /usr/local/bin/dnsrecon
    cd -
fi

# Install Go
echo "🐹 Installing Go..."
if ! command -v go &> /dev/null; then
    wget -q https://go.dev/dl/go1.21.0.linux-amd64.tar.gz
    sudo tar -C /usr/local -xzf go1.21.0.linux-amd64.tar.gz
    rm go1.21.0.linux-amd64.tar.gz
    export PATH=$PATH:/usr/local/go/bin
    echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.bashrc
    echo 'export PATH=$PATH:~/go/bin' >> ~/.bashrc
fi

# Set Go environment
export GOPATH=$HOME/go
export PATH=$PATH:/usr/local/go/bin:$GOPATH/bin

# Install modern security tools
echo "⚡ Installing modern security tools..."

# ProjectDiscovery tools
echo "Installing ProjectDiscovery suite..."
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install -v github.com/projectdiscovery/notify/cmd/notify@latest

# Additional reconnaissance tools
echo "Installing additional reconnaissance tools..."
go install -v github.com/ffuf/ffuf/v2@latest
go install -v github.com/tomnomnom/waybackurls@latest
go install -v github.com/tomnomnom/gf@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest
go install -v github.com/tomnomnom/httprobe@latest
go install -v github.com/tomnomnom/assetfinder@latest

# Web application testing tools
echo "Installing web application testing tools..."
go install -v github.com/jaeles-project/jaeles@latest
go install -v github.com/dwisiswant0/crlfuzz/cmd/crlfuzz@latest
go install -v github.com/hahwul/dalfox/v2@latest

# API testing tools
echo "Installing API testing tools..."
go install -v github.com/assetnote/kiterunner/cmd/kr@latest

# Install Python security tools
echo "🐍 Installing Python security tools..."
pip3 install --upgrade pip

# Core Python packages
pip3 install requests aiohttp asyncio beautifulsoup4 lxml
pip3 install python-nmap dnspython whois
pip3 install jinja2 markdown reportlab fpdf2
pip3 install paramiko cryptography
pip3 install selenium webdriver-manager

# Advanced Python security tools
pip3 install dirsearch
pip3 install arjun
pip3 install paramspider
pip3 install sublist3r
pip3 install shodan
pip3 install censys
pip3 install waybackpy
pip3 install builtwith
pip3 install python-whois
pip3 install dnspython3
pip3 install colorama
pip3 install tqdm
pip3 install click

# Mobile and API testing tools
echo "📱 Installing mobile and API testing tools..."
pip3 install frida-tools
pip3 install objection
pip3 install androguard
pip3 install apktool
pip3 install jadx
pip3 install mitmproxy
pip3 install burp-rest-api
pip3 install postman-collection

# Install additional mobile testing tools
if ! command -v adb &> /dev/null; then
    echo "Installing Android SDK tools..."
    sudo apt-get install -y android-tools-adb android-tools-fastboot || echo "Android tools not available"
fi

# AI and ML packages
echo "🤖 Installing AI/ML packages..."
pip3 install torch transformers accelerate
pip3 install scikit-learn numpy pandas

# Install additional tools via package managers
echo "📱 Installing additional specialized tools..."

# Install amass
if ! command -v amass &> /dev/null; then
    echo "Installing amass..."
    wget -q https://github.com/OWASP/Amass/releases/download/v3.23.3/amass_linux_amd64.zip
    unzip -q amass_linux_amd64.zip
    sudo mv amass_linux_amd64/amass /usr/local/bin/
    rm -rf amass_linux_amd64*
fi

# Install aquatone
if ! command -v aquatone &> /dev/null; then
    echo "Installing aquatone..."
    wget -q https://github.com/michenriksen/aquatone/releases/download/v1.7.0/aquatone_linux_amd64_1.7.0.zip
    unzip -q aquatone_linux_amd64_1.7.0.zip
    sudo mv aquatone /usr/local/bin/
    rm aquatone_linux_amd64_1.7.0.zip
fi

# Install subjack
echo "Installing subjack..."
go install -v github.com/haccer/subjack@latest

# Install additional Go-based security tools
echo "Installing additional Go security tools..."
go install -v github.com/projectdiscovery/chaos-client/cmd/chaos@latest
go install -v github.com/projectdiscovery/uncover/cmd/uncover@latest
go install -v github.com/projectdiscovery/mapcidr/cmd/mapcidr@latest
go install -v github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest
go install -v github.com/projectdiscovery/proxify/cmd/proxify@latest
go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest
go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-server@latest

# Install Burp Suite Community Edition
echo "🔥 Installing Burp Suite Community Edition..."
if [ ! -f "/opt/burpsuite/burpsuite_community.jar" ]; then
    sudo mkdir -p /opt/burpsuite
    wget -q "https://portswigger.net/burp/releases/download?product=community&version=2023.10.3.7&type=Jar" -O /tmp/burpsuite_community.jar
    sudo mv /tmp/burpsuite_community.jar /opt/burpsuite/
    
    # Create Burp Suite launcher script
    sudo tee /usr/local/bin/burpsuite << 'EOF'
#!/bin/bash
java -jar /opt/burpsuite/burpsuite_community.jar "$@"
EOF
    sudo chmod +x /usr/local/bin/burpsuite
fi

# Install additional reconnaissance tools
echo "🔍 Installing additional reconnaissance tools..."
go install -v github.com/tomnomnom/meg@latest
go install -v github.com/tomnomnom/unfurl@latest
go install -v github.com/tomnomnom/anew@latest
go install -v github.com/tomnomnom/qsreplace@latest
go install -v github.com/hakluke/hakrawler@latest
go install -v github.com/hakluke/hakrevdns@latest
go install -v github.com/hakluke/haklistgen@latest

# Install vulnerability scanners
echo "🛡️ Installing vulnerability scanners..."
go install -v github.com/future-architect/vuls@latest
go install -v github.com/greenbone/gvm-tools@latest || pip3 install gvm-tools

# Install gobuster (if not already installed)
if ! command -v gobuster &> /dev/null; then
    go install -v github.com/OJ/gobuster/v3@latest
fi

# Create nuclei templates directory and update
echo "📋 Setting up nuclei templates..."
mkdir -p ~/nuclei-templates
nuclei -update-templates -silent || true

# Create wordlists directory
echo "📚 Setting up wordlists..."
mkdir -p ~/wordlists
cd ~/wordlists

# Download SecLists
if [ ! -d "SecLists" ]; then
    echo "Downloading SecLists..."
    git clone --depth 1 https://github.com/danielmiessler/SecLists.git
fi

# Download common wordlists
if [ ! -f "common.txt" ]; then
    wget -q https://raw.githubusercontent.com/v0re/dirb/master/wordlists/common.txt
fi

if [ ! -f "directory-list-2.3-medium.txt" ]; then
    wget -q https://raw.githubusercontent.com/daviddias/node-dirbuster/master/lists/directory-list-2.3-medium.txt
fi

# Set up gf patterns
echo "🔍 Setting up gf patterns..."
mkdir -p ~/.gf
git clone https://github.com/1ndianl33t/Gf-Patterns ~/.gf || true
git clone https://github.com/tomnomnom/gf ~/.gf-examples || true

# Install Chrome for headless testing
echo "🌐 Installing Chrome for headless testing..."
wget -q -O - https://dl.google.com/linux/linux_signing_key.pub | sudo apt-key add -
echo "deb [arch=amd64] http://dl.google.com/linux/chrome/deb/ stable main" | sudo tee /etc/apt/sources.list.d/google-chrome.list
sudo apt-get update -qq
sudo apt-get install -y google-chrome-stable

# Install additional Python packages for web testing
pip3 install selenium-wire
pip3 install playwright
playwright install chromium

# Create tool verification script
echo "✅ Creating tool verification script..."
cat > ~/verify_tools.sh << 'EOF'
#!/bin/bash
echo "🔍 Verifying installed tools..."

tools=(
    "nmap" "masscan" "gobuster" "nikto" "dirb" "wpscan"
    "sqlmap" "hydra" "john" "hashcat"
    "nuclei" "subfinder" "httpx" "katana" "naabu"
    "ffuf" "waybackurls" "gf" "gau" "httprobe"
    "assetfinder" "amass" "aquatone" "subjack"
)

for tool in "${tools[@]}"; do
    if command -v $tool &> /dev/null; then
        echo "✅ $tool - installed"
    else
        echo "❌ $tool - missing"
    fi
done

echo "🐍 Python packages:"
python3 -c "
import sys
packages = ['requests', 'aiohttp', 'beautifulsoup4', 'nmap', 'dns', 'whois', 'jinja2', 'reportlab', 'selenium', 'torch', 'transformers']
for pkg in packages:
    try:
        __import__(pkg)
        print(f'✅ {pkg} - installed')
    except ImportError:
        print(f'❌ {pkg} - missing')
"
EOF

chmod +x ~/verify_tools.sh

# Run verification
echo "🔍 Running tool verification..."
bash ~/verify_tools.sh

# Set up environment variables
echo "🌍 Setting up environment variables..."
cat >> ~/.bashrc << 'EOF'

# Security Tools Environment
export PATH=$PATH:/usr/local/go/bin:~/go/bin
export GOPATH=$HOME/go
export NUCLEI_TEMPLATES_PATH=$HOME/nuclei-templates
export WORDLISTS_PATH=$HOME/wordlists
export GF_PATTERNS_PATH=$HOME/.gf

# Tool aliases for convenience
alias ll='ls -la'
alias nse='nmap --script'
alias httpx-alive='httpx -silent -mc 200,301,302,403'
alias subfinder-all='subfinder -all -recursive'
alias nuclei-critical='nuclei -severity critical,high'
EOF

echo "🎉 Security tools installation completed!"
echo "📝 Run 'source ~/.bashrc' to reload environment variables"
echo "🔍 Run '~/verify_tools.sh' to verify all tools are working"
echo ""
echo "🚀 Your autonomous penetration testing environment is ready!"