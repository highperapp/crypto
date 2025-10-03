#!/bin/bash

# HighPer Crypto Rust Library Build Script

set -e

echo "Building HighPer Crypto Rust library..."

# Check if Rust is installed
if ! command -v cargo &> /dev/null; then
    echo "Error: Rust/Cargo not found. Please install Rust first."
    echo "Visit: https://rustup.rs/"
    exit 1
fi

# Create target directory if it doesn't exist
mkdir -p target/release

# Build the library
echo "Compiling Rust library..."
cargo build --release

# Check if build was successful
if [ -f "target/release/libhighper_crypto.so" ] || [ -f "target/release/libhighper_crypto.dylib" ] || [ -f "target/release/highper_crypto.dll" ]; then
    echo "✅ Build successful!"
    
    # Copy to system locations (optional)
    if [ "$1" = "--install" ]; then
        echo "Installing library to system paths..."
        
        if [[ "$OSTYPE" == "linux-gnu"* ]]; then
            sudo cp target/release/libhighper_crypto.so /usr/local/lib/
            sudo ldconfig
            echo "✅ Installed to /usr/local/lib/libhighper_crypto.so"
        elif [[ "$OSTYPE" == "darwin"* ]]; then
            sudo cp target/release/libhighper_crypto.dylib /usr/local/lib/
            echo "✅ Installed to /usr/local/lib/libhighper_crypto.dylib"
        elif [[ "$OSTYPE" == "msys" ]] || [[ "$OSTYPE" == "win32" ]]; then
            cp target/release/highper_crypto.dll /c/Windows/System32/
            echo "✅ Installed to System32/highper_crypto.dll"
        fi
    fi
    
    echo "\n📍 Library locations:"
    find target/release -name "*highper_crypto*" -type f
    
else
    echo "❌ Build failed!"
    exit 1
fi

echo "\n🚀 HighPer Crypto Rust library ready!"
echo "To install system-wide, run: ./build.sh --install"