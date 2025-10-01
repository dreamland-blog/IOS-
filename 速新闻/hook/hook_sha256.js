/**
 * 🔐 iOS 哈希加密全面Hook脚本
 * 监控和分析iOS应用中的哈希计算操作 (MD5, SHA1, SHA256, SHA512等)
 */

console.log(`
╔══════════════════════════════════════════════════════════════╗
║                   iOS 哈希加密 Hook 脚本                    ║
║        监控CommonCrypto和OpenSSL的哈希计算操作              ║
╚══════════════════════════════════════════════════════════════╝
`);

// 存储哈希操作数据
var hash_operations = [];
var operation_counter = 0;

// 哈希算法常量定义
const CC_MD5_DIGEST_LENGTH = 16;
const CC_SHA1_DIGEST_LENGTH = 20;
const CC_SHA224_DIGEST_LENGTH = 28;
const CC_SHA256_DIGEST_LENGTH = 32;
const CC_SHA384_DIGEST_LENGTH = 48;
const CC_SHA512_DIGEST_LENGTH = 64;

// 哈希算法名称映射
const HASH_ALGORITHMS = {
    'CC_MD5': { name: 'MD5', length: CC_MD5_DIGEST_LENGTH },
    'CC_SHA1': { name: 'SHA1', length: CC_SHA1_DIGEST_LENGTH },
    'CC_SHA224': { name: 'SHA224', length: CC_SHA224_DIGEST_LENGTH },
    'CC_SHA256': { name: 'SHA256', length: CC_SHA256_DIGEST_LENGTH },
    'CC_SHA384': { name: 'SHA384', length: CC_SHA384_DIGEST_LENGTH },
    'CC_SHA512': { name: 'SHA512', length: CC_SHA512_DIGEST_LENGTH }
};

// 安全地读取内存数据
function safeReadData(ptr, length, maxLength = 200) {
    try {
        if (!ptr || ptr.isNull() || length <= 0) {
            return "[空数据]";
        }
        
        var actualLength = Math.min(length, maxLength);
        var data = Memory.readByteArray(ptr, actualLength);
        
        // 尝试读取为UTF-8字符串
        try {
            var str = Memory.readUtf8String(ptr, actualLength);
            if (str && str.length > 0 && isPrintableString(str)) {
                return `"${str}"${length > maxLength ? '...(截断)' : ''}`;
            }
        } catch(e) {}
        
        // 显示十六进制
        var hex = Array.from(new Uint8Array(data))
            .map(b => b.toString(16).padStart(2, '0'))
            .join(' ');
        return `[HEX] ${hex}${length > maxLength ? '...' : ''}`;
        
    } catch(e) {
        return `[读取失败: ${e.message}]`;
    }
}

// 检查字符串是否可打印
function isPrintableString(str) {
    for (let i = 0; i < str.length; i++) {
        var code = str.charCodeAt(i);
        if (code < 32 || code > 126) {
            if (code !== 10 && code !== 13 && code !== 9) {
                return false;
            }
        }
    }
    return true;
}

// 显示十六进制数据
function showHexDump(ptr, length, title = "数据内容") {
    try {
        if (!ptr || ptr.isNull() || length <= 0) return;
        
        var actualLength = Math.min(length, 256);
        var data = Memory.readByteArray(ptr, actualLength);
        
        console.log(`[📊 ${title}] (长度: ${length} 字节)`);
        console.log(hexdump(data, {
            ansi: false,
            header: false,
            length: actualLength
        }));
        
        if (length > actualLength) {
            console.log(`... 省略 ${length - actualLength} 字节`);
        }
    } catch(e) {
        console.log(`[❌ ${title}] 读取失败: ${e.message}`);
    }
}

// 将哈希结果格式化为十六进制字符串
function formatHashResult(ptr, length) {
    try {
        if (!ptr || ptr.isNull() || length <= 0) {
            return "[空哈希]";
        }
        
        var data = Memory.readByteArray(ptr, length);
        var hex = Array.from(new Uint8Array(data))
            .map(b => b.toString(16).padStart(2, '0'))
            .join('');
        return hex;
    } catch(e) {
        return `[读取失败: ${e.message}]`;
    }
}

// 记录哈希操作
function recordHashOperation(algorithm, inputData, inputLength, hashResult, success = true) {
    operation_counter++;
    hash_operations.push({
        id: operation_counter,
        algorithm: algorithm,
        inputLength: inputLength,
        inputData: inputData,
        hashResult: hashResult,
        timestamp: Date.now(),
        success: success
    });
}

// 1. Hook CC_MD5 - MD5哈希函数
function hookMD5() {
    console.log("[🎯] Hook CC_MD5 - MD5 哈希函数");
    
    var CC_MD5 = Module.findExportByName("libSystem.B.dylib", "CC_MD5");
    if (CC_MD5) {
        console.log(`[✅] 找到 CC_MD5: ${CC_MD5}`);
        
        Interceptor.attach(CC_MD5, {
            onEnter: function(args) {
                // CC_MD5(const void *data, CC_LONG len, unsigned char *md)
                this.dataPtr = args[0];
                this.dataLength = args[1].toInt32();
                this.mdPtr = args[2];
                this.operationId = operation_counter + 1;
                
                console.log(`\n[🔐 MD5 #${this.operationId}] MD5 哈希计算`);
                console.log(`[📝 数据长度] ${this.dataLength} 字节`);
                
                // 显示输入数据
                var inputData = safeReadData(this.dataPtr, this.dataLength);
                console.log(`[📥 输入数据] ${inputData}`);
                
                // 如果数据较小，显示详细十六进制
                if (this.dataLength <= 128) {
                    showHexDump(this.dataPtr, this.dataLength, "输入数据详情");
                }
                
                // 记录调用堆栈
                console.log(`[📚 调用堆栈]`);
                Thread.backtrace(this.context, Backtracer.ACCURATE).slice(0, 3)
                    .forEach((addr, i) => {
                        var module = Process.findModuleByAddress(addr);
                        if (module) {
                            var offset = addr.sub(module.base);
                            var symbol = DebugSymbol.fromAddress(addr);
                            console.log(`  ${i}: ${module.name} + 0x${offset.toString(16)} ${symbol.name || ''}`);
                        }
                    });
            },
            
            onLeave: function(retval) {
                // MD5总是返回指向输出缓冲区的指针
                console.log(`\n[📊 MD5 #${this.operationId}] 计算完成`);
                
                if (this.mdPtr && !this.mdPtr.isNull()) {
                    var hashResult = formatHashResult(this.mdPtr, CC_MD5_DIGEST_LENGTH);
                    console.log(`[🔗 MD5结果] ${hashResult}`);
                    
                    showHexDump(this.mdPtr, CC_MD5_DIGEST_LENGTH, "MD5哈希值");
                    
                    // 记录操作
                    var inputData = safeReadData(this.dataPtr, Math.min(this.dataLength, 50));
                    recordHashOperation('MD5', inputData, this.dataLength, hashResult);
                }
                
                console.log(`${'═'.repeat(80)}\n`);
            }
        });
        
        console.log("✅ CC_MD5 Hook 设置完成");
    } else {
        console.log("❌ 未找到 CC_MD5 函数");
    }
}

// 2. Hook CC_SHA1 - SHA1哈希函数
function hookSHA1() {
    console.log("[🎯] Hook CC_SHA1 - SHA1 哈希函数");
    
    var CC_SHA1 = Module.findExportByName("libSystem.B.dylib", "CC_SHA1");
    if (CC_SHA1) {
        console.log(`[✅] 找到 CC_SHA1: ${CC_SHA1}`);
        
        Interceptor.attach(CC_SHA1, {
            onEnter: function(args) {
                this.dataPtr = args[0];
                this.dataLength = args[1].toInt32();
                this.mdPtr = args[2];
                this.operationId = operation_counter + 1;
                
                console.log(`\n[🔐 SHA1 #${this.operationId}] SHA1 哈希计算`);
                console.log(`[📝 数据长度] ${this.dataLength} 字节`);
                console.log(`[📥 输入数据] ${safeReadData(this.dataPtr, this.dataLength)}`);
                
                if (this.dataLength <= 128) {
                    showHexDump(this.dataPtr, this.dataLength, "输入数据详情");
                }
            },
            
            onLeave: function(retval) {
                console.log(`\n[📊 SHA1 #${this.operationId}] 计算完成`);
                
                if (this.mdPtr && !this.mdPtr.isNull()) {
                    var hashResult = formatHashResult(this.mdPtr, CC_SHA1_DIGEST_LENGTH);
                    console.log(`[🔗 SHA1结果] ${hashResult}`);
                    
                    showHexDump(this.mdPtr, CC_SHA1_DIGEST_LENGTH, "SHA1哈希值");
                    
                    var inputData = safeReadData(this.dataPtr, Math.min(this.dataLength, 50));
                    recordHashOperation('SHA1', inputData, this.dataLength, hashResult);
                }
                
                console.log(`${'═'.repeat(80)}\n`);
            }
        });
        
        console.log("✅ CC_SHA1 Hook 设置完成");
    } else {
        console.log("❌ 未找到 CC_SHA1 函数");
    }
}

// 3. Hook CC_SHA256 - SHA256哈希函数
function hookSHA256() {
    console.log("[🎯] Hook CC_SHA256 - SHA256 哈希函数");
    
    var CC_SHA256 = Module.findExportByName("libSystem.B.dylib", "CC_SHA256");
    if (CC_SHA256) {
        console.log(`[✅] 找到 CC_SHA256: ${CC_SHA256}`);
        
        Interceptor.attach(CC_SHA256, {
            onEnter: function(args) {
                this.dataPtr = args[0];
                this.dataLength = args[1].toInt32();
                this.mdPtr = args[2];
                this.operationId = operation_counter + 1;
                
                console.log(`\n[🔐 SHA256 #${this.operationId}] SHA256 哈希计算`);
                console.log(`[📝 数据长度] ${this.dataLength} 字节`);
                console.log(`[📥 输入数据] ${safeReadData(this.dataPtr, this.dataLength)}`);
                
                if (this.dataLength <= 128) {
                    showHexDump(this.dataPtr, this.dataLength, "输入数据详情");
                }
            },
            
            onLeave: function(retval) {
                console.log(`\n[📊 SHA256 #${this.operationId}] 计算完成`);
                
                if (this.mdPtr && !this.mdPtr.isNull()) {
                    var hashResult = formatHashResult(this.mdPtr, CC_SHA256_DIGEST_LENGTH);
                    console.log(`[🔗 SHA256结果] ${hashResult}`);
                    
                    showHexDump(this.mdPtr, CC_SHA256_DIGEST_LENGTH, "SHA256哈希值");
                    
                    var inputData = safeReadData(this.dataPtr, Math.min(this.dataLength, 50));
                    recordHashOperation('SHA256', inputData, this.dataLength, hashResult);
                }
                
                console.log(`${'═'.repeat(80)}\n`);
            }
        });
        
        console.log("✅ CC_SHA256 Hook 设置完成");
    } else {
        console.log("❌ 未找到 CC_SHA256 函数");
    }
}

// 4. Hook CC_SHA512 - SHA512哈希函数
function hookSHA512() {
    console.log("[🎯] Hook CC_SHA512 - SHA512 哈希函数");
    
    var CC_SHA512 = Module.findExportByName("libSystem.B.dylib", "CC_SHA512");
    if (CC_SHA512) {
        console.log(`[✅] 找到 CC_SHA512: ${CC_SHA512}`);
        
        Interceptor.attach(CC_SHA512, {
            onEnter: function(args) {
                this.dataPtr = args[0];
                this.dataLength = args[1].toInt32();
                this.mdPtr = args[2];
                this.operationId = operation_counter + 1;
                
                console.log(`\n[🔐 SHA512 #${this.operationId}] SHA512 哈希计算`);
                console.log(`[📝 数据长度] ${this.dataLength} 字节`);
                console.log(`[📥 输入数据] ${safeReadData(this.dataPtr, this.dataLength)}`);
                
                if (this.dataLength <= 128) {
                    showHexDump(this.dataPtr, this.dataLength, "输入数据详情");
                }
            },
            
            onLeave: function(retval) {
                console.log(`\n[📊 SHA512 #${this.operationId}] 计算完成`);
                
                if (this.mdPtr && !this.mdPtr.isNull()) {
                    var hashResult = formatHashResult(this.mdPtr, CC_SHA512_DIGEST_LENGTH);
                    console.log(`[🔗 SHA512结果] ${hashResult}`);
                    
                    showHexDump(this.mdPtr, CC_SHA512_DIGEST_LENGTH, "SHA512哈希值");
                    
                    var inputData = safeReadData(this.dataPtr, Math.min(this.dataLength, 50));
                    recordHashOperation('SHA512', inputData, this.dataLength, hashResult);
                }
                
                console.log(`${'═'.repeat(80)}\n`);
            }
        });
        
        console.log("✅ CC_SHA512 Hook 设置完成");
    } else {
        console.log("❌ 未找到 CC_SHA512 函数");
    }
}

// 5. Hook HMAC函数 - 基于哈希的消息认证码
function hookHMAC() {
    console.log("[🎯] Hook CCHmac - HMAC 消息认证码");
    
    var CCHmac = Module.findExportByName("libSystem.B.dylib", "CCHmac");
    if (CCHmac) {
        console.log(`[✅] 找到 CCHmac: ${CCHmac}`);
        
        Interceptor.attach(CCHmac, {
            onEnter: function(args) {
                // CCHmac(CCHmacAlgorithm algorithm, const void *key, size_t keyLength,
                //        const void *data, size_t dataLength, void *macOut)
                var algorithm = args[0].toInt32();
                this.keyPtr = args[1];
                this.keyLength = args[2].toInt32();
                this.dataPtr = args[3];
                this.dataLength = args[4].toInt32();
                this.macOutPtr = args[5];
                this.operationId = operation_counter + 1;
                
                var algorithmName = "Unknown";
                var outputLength = 0;
                switch(algorithm) {
                    case 0: algorithmName = "SHA1"; outputLength = 20; break;
                    case 1: algorithmName = "MD5"; outputLength = 16; break;
                    case 2: algorithmName = "SHA256"; outputLength = 32; break;
                    case 3: algorithmName = "SHA384"; outputLength = 48; break;
                    case 4: algorithmName = "SHA512"; outputLength = 64; break;
                    case 5: algorithmName = "SHA224"; outputLength = 28; break;
                }
                
                this.algorithmName = algorithmName;
                this.outputLength = outputLength;
                
                console.log(`\n[🔐 HMAC #${this.operationId}] HMAC-${algorithmName} 计算`);
                console.log(`[📝 密钥长度] ${this.keyLength} 字节`);
                console.log(`[📝 数据长度] ${this.dataLength} 字节`);
                
                // 显示密钥（敏感信息，谨慎显示）
                console.log(`[🔑 HMAC密钥] ${safeReadData(this.keyPtr, this.keyLength, 32)}`);
                
                // 显示输入数据
                console.log(`[📥 输入数据] ${safeReadData(this.dataPtr, this.dataLength)}`);
                
                if (this.dataLength <= 100) {
                    showHexDump(this.dataPtr, this.dataLength, "输入数据详情");
                }
            },
            
            onLeave: function(retval) {
                console.log(`\n[📊 HMAC #${this.operationId}] HMAC-${this.algorithmName} 计算完成`);
                
                if (this.macOutPtr && !this.macOutPtr.isNull() && this.outputLength > 0) {
                    var hmacResult = formatHashResult(this.macOutPtr, this.outputLength);
                    console.log(`[🔗 HMAC结果] ${hmacResult}`);
                    
                    showHexDump(this.macOutPtr, this.outputLength, `HMAC-${this.algorithmName}值`);
                    
                    var inputData = safeReadData(this.dataPtr, Math.min(this.dataLength, 50));
                    recordHashOperation(`HMAC-${this.algorithmName}`, inputData, this.dataLength, hmacResult);
                }
                
                console.log(`${'═'.repeat(80)}\n`);
            }
        });
        
        console.log("✅ CCHmac Hook 设置完成");
    } else {
        console.log("❌ 未找到 CCHmac 函数");
    }
}

// 6. Hook OpenSSL 哈希函数
function hookOpenSSLHash() {
    console.log("[🎯] Hook OpenSSL 哈希函数");
    
    // Hook MD5
    var MD5 = Module.findExportByName("libcrypto.dylib", "MD5");
    if (MD5) {
        console.log(`[✅] 找到 OpenSSL MD5: ${MD5}`);
        
        Interceptor.attach(MD5, {
            onEnter: function(args) {
                this.dataPtr = args[0];
                this.dataLength = args[1].toInt32();
                this.mdPtr = args[2];
                this.operationId = operation_counter + 1;
                
                console.log(`\n[🔐 OpenSSL MD5 #${this.operationId}] MD5 哈希计算`);
                console.log(`[📝 数据长度] ${this.dataLength} 字节`);
                console.log(`[📥 输入数据] ${safeReadData(this.dataPtr, this.dataLength)}`);
            },
            
            onLeave: function(retval) {
                console.log(`\n[📊 OpenSSL MD5 #${this.operationId}] 计算完成`);
                
                if (this.mdPtr && !this.mdPtr.isNull()) {
                    var hashResult = formatHashResult(this.mdPtr, 16);
                    console.log(`[🔗 MD5结果] ${hashResult}`);
                    
                    var inputData = safeReadData(this.dataPtr, Math.min(this.dataLength, 50));
                    recordHashOperation('OpenSSL-MD5', inputData, this.dataLength, hashResult);
                }
                
                console.log(`${'─'.repeat(60)}\n`);
            }
        });
        
        console.log("✅ OpenSSL MD5 Hook 设置完成");
    }
    
    // Hook SHA1
    var SHA1 = Module.findExportByName("libcrypto.dylib", "SHA1");
    if (SHA1) {
        console.log(`[✅] 找到 OpenSSL SHA1: ${SHA1}`);
        
        Interceptor.attach(SHA1, {
            onEnter: function(args) {
                this.dataPtr = args[0];
                this.dataLength = args[1].toInt32();
                this.mdPtr = args[2];
                this.operationId = operation_counter + 1;
                
                console.log(`\n[🔐 OpenSSL SHA1 #${this.operationId}] SHA1 哈希计算`);
                console.log(`[📝 数据长度] ${this.dataLength} 字节`);
                console.log(`[📥 输入数据] ${safeReadData(this.dataPtr, this.dataLength)}`);
            },
            
            onLeave: function(retval) {
                console.log(`\n[📊 OpenSSL SHA1 #${this.operationId}] 计算完成`);
                
                if (this.mdPtr && !this.mdPtr.isNull()) {
                    var hashResult = formatHashResult(this.mdPtr, 20);
                    console.log(`[🔗 SHA1结果] ${hashResult}`);
                    
                    var inputData = safeReadData(this.dataPtr, Math.min(this.dataLength, 50));
                    recordHashOperation('OpenSSL-SHA1', inputData, this.dataLength, hashResult);
                }
                
                console.log(`${'─'.repeat(60)}\n`);
            }
        });
        
        console.log("✅ OpenSSL SHA1 Hook 设置完成");
    }
    
    // Hook SHA256
    var SHA256 = Module.findExportByName("libcrypto.dylib", "SHA256");
    if (SHA256) {
        console.log(`[✅] 找到 OpenSSL SHA256: ${SHA256}`);
        
        Interceptor.attach(SHA256, {
            onEnter: function(args) {
                this.dataPtr = args[0];
                this.dataLength = args[1].toInt32();
                this.mdPtr = args[2];
                this.operationId = operation_counter + 1;
                
                console.log(`\n[🔐 OpenSSL SHA256 #${this.operationId}] SHA256 哈希计算`);
                console.log(`[📝 数据长度] ${this.dataLength} 字节`);
                console.log(`[📥 输入数据] ${safeReadData(this.dataPtr, this.dataLength)}`);
            },
            
            onLeave: function(retval) {
                console.log(`\n[📊 OpenSSL SHA256 #${this.operationId}] 计算完成`);
                
                if (this.mdPtr && !this.mdPtr.isNull()) {
                    var hashResult = formatHashResult(this.mdPtr, 32);
                    console.log(`[🔗 SHA256结果] ${hashResult}`);
                    
                    var inputData = safeReadData(this.dataPtr, Math.min(this.dataLength, 50));
                    recordHashOperation('OpenSSL-SHA256', inputData, this.dataLength, hashResult);
                }
                
                console.log(`${'─'.repeat(60)}\n`);
            }
        });
        
        console.log("✅ OpenSSL SHA256 Hook 设置完成");
    }
}

// 7. Hook 自定义哈希函数 (通过符号搜索)
function hookCustomHashFunctions() {
    console.log("[🎯] 搜索可能的自定义哈希函数");
    
    // 搜索可能包含hash的函数名
    var hashSymbols = Module.enumerateSymbols().filter(symbol => {
        var name = symbol.name.toLowerCase();
        return (name.includes('hash') || name.includes('digest') || name.includes('checksum')) 
               && symbol.type === 'function'
               && symbol.section !== '__TEXT.__stubs';
    });
    
    if (hashSymbols.length > 0) {
        console.log(`[✅] 找到 ${hashSymbols.length} 个可能的哈希相关函数:`);
        
        hashSymbols.slice(0, 10).forEach((symbol, i) => {
            console.log(`  ${i + 1}. ${symbol.name} @ ${symbol.address}`);
            
            // Hook 前几个看起来像自定义哈希的函数
            if (i < 3 && symbol.name.includes('hash')) {
                try {
                    Interceptor.attach(symbol.address, {
                        onEnter: function(args) {
                            console.log(`\n[🔐 自定义哈希] ${symbol.name} 被调用`);
                            console.log(`[📝 参数1] ${safeReadData(args[0], 50)}`);
                            console.log(`[📝 参数2] ${args[1]}`);
                        },
                        
                        onLeave: function(retval) {
                            console.log(`[📊 自定义哈希] ${symbol.name} 返回: ${retval}`);
                            console.log(`${'─'.repeat(60)}\n`);
                        }
                    });
                    
                    console.log(`  ✅ 已Hook: ${symbol.name}`);
                } catch(e) {
                    console.log(`  ❌ Hook失败: ${symbol.name} - ${e.message}`);
                }
            }
        });
    } else {
        console.log("❌ 未找到自定义哈希函数");
    }
}

// 8. Hook NSString 的 hash 方法 (Objective-C)
function hookNSStringHash() {
    console.log("[🎯] Hook NSString hash 方法");
    
    try {
        var NSString = ObjC.classes.NSString;
        if (NSString && NSString['- hash']) {
            console.log(`[✅] 找到 NSString hash 方法`);
            
            Interceptor.attach(NSString['- hash'].implementation, {
                onEnter: function(args) {
                    this.operationId = operation_counter + 1;
                    this.nsString = ObjC.Object(args[0]);
                    var stringValue = this.nsString.toString();
                    
                    console.log(`\n[🔐 NSString Hash #${this.operationId}] 字符串哈希计算`);
                    console.log(`[📥 字符串] "${stringValue}"`);
                    console.log(`[📝 长度] ${stringValue.length} 字符`);
                },
                
                onLeave: function(retval) {
                    var hashValue = retval.toInt32();
                    console.log(`[🔗 哈希结果] ${hashValue} (0x${hashValue.toString(16)})`);
                    
                    recordHashOperation('NSString-hash', this.nsString.toString(), 
                                       this.nsString.toString().length, hashValue.toString());
                    
                    console.log(`${'─'.repeat(60)}\n`);
                }
            });
            
            console.log("✅ NSString hash Hook 设置完成");
        }
    } catch(e) {
        console.log(`❌ Hook NSString hash 失败: ${e.message}`);
    }
}

// 9. 统计和汇总函数
function showHashOperationSummary() {
    console.log(`\n📊 哈希操作统计:`);
    console.log(`━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━`);
    
    if (hash_operations.length > 0) {
        console.log(`🔐 总操作数: ${hash_operations.length}`);
        
        // 按算法类型分组统计
        var algorithms = {};
        hash_operations.forEach(op => {
            algorithms[op.algorithm] = (algorithms[op.algorithm] || 0) + 1;
        });
        
        console.log(`\n📈 算法使用统计:`);
        Object.keys(algorithms).forEach(alg => {
            console.log(`   ${alg}: ${algorithms[alg]} 次`);
        });
        
        console.log(`\n🕐 最近5次哈希操作:`);
        hash_operations.slice(-5).forEach((op, i) => {
            var time = new Date(op.timestamp).toLocaleTimeString();
            var shortInput = op.inputData.length > 30 ? op.inputData.substring(0, 30) + '...' : op.inputData;
            var shortHash = op.hashResult.length > 20 ? op.hashResult.substring(0, 20) + '...' : op.hashResult;
            console.log(`${i + 1}. [${time}] ${op.algorithm} - 输入:${shortInput} -> ${shortHash}`);
        });
        
        console.log(`\n🔍 常见输入数据模式:`);
        var patterns = {};
        hash_operations.forEach(op => {
            var input = op.inputData.replace(/[0-9]/g, 'N').replace(/[a-f]/gi, 'H');
            patterns[input] = (patterns[input] || 0) + 1;
        });
        
        Object.keys(patterns).slice(0, 3).forEach(pattern => {
            console.log(`   ${pattern}: ${patterns[pattern]} 次`);
        });
        
    } else {
        console.log(`⚠️  暂未检测到哈希操作`);
        console.log(`💡 建议:`);
        console.log(`   • 在App中执行登录、签名验证等操作`);
        console.log(`   • 检查App是否使用了哈希算法`);
        console.log(`   • 确认App已加载相关的加密库`);
    }
    
    console.log(`━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n`);
}

// 启动所有Hash Hook
function startHashHooks() {
    console.log("\n🚀 启动iOS哈希加密Hook...\n");
    
    hookMD5();                  // MD5哈希
    hookSHA1();                 // SHA1哈希
    hookSHA256();               // SHA256哈希
    hookSHA512();               // SHA512哈希
    hookHMAC();                 // HMAC消息认证码
    hookOpenSSLHash();          // OpenSSL哈希函数
    hookCustomHashFunctions();  // 自定义哈希函数
    hookNSStringHash();         // NSString哈希方法
    
    console.log("\n✅ 所有哈希Hook设置完成！");
    
    // 每60秒输出一次统计
    setInterval(showHashOperationSummary, 60000);
}

// 导出一些有用的函数供控制台调用
global.showHashSummary = showHashOperationSummary;
global.clearHashHistory = function() {
    hash_operations = [];
    operation_counter = 0;
    console.log("✅ 哈希操作历史已清空");
};

// 启动Hook
startHashHooks();

console.log(`
🎯 哈希Hook监控已启动！

🔍 监控范围:
  • CommonCrypto框架: MD5, SHA1, SHA256, SHA512, HMAC
  • OpenSSL库: MD5, SHA1, SHA256等哈希函数
  • NSString哈希方法
  • 自定义哈希函数 (通过符号搜索)
  • 输入数据、哈希结果完整记录

💡 使用建议:
  • 在App中执行登录、签名、数据验证等操作
  • 观察控制台输出的哈希信息
  • 分析哈希算法选择和使用场景
  • 检查是否使用了自定义哈希算法

📚 控制台命令:
  • showHashSummary() - 显示哈希操作统计
  • clearHashHistory() - 清空哈希操作历史

🔒 安全提醒:
  • Hook会显示哈希输入数据，请注意敏感信息
  • HMAC操作会显示密钥，请在安全环境使用
  • 建议在测试环境中使用此脚本

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
`);
