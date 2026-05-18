<?php
/**
 * PassKeep - Clase de Cifrado
 * 
 * Maneja cifrado/descifrado AES-256-GCM y derivación de clave PBKDF2.
 */

class Crypto {
    
    /**
     * Deriva una clave de cifrado a partir de la passphrase maestra.
     * 
     * @param string $passphrase La passphrase maestra.
     * @param string $salt Sal para PBKDF2 (opcional, se genera si no se provee).
     * @return array{key: string, salt: string} Clave derivada (hex) y salt (hex).
     */
    public static function deriveKey(string $passphrase, ?string $salt = null): array {
        if ($salt === null) {
            $salt = bin2hex(random_bytes(SALT_LENGTH));
        }
        
        $key = hash_pbkdf2(
            PBKDF2_ALGO,
            $passphrase,
            hex2bin($salt),
            PBKDF2_ITERATIONS,
            KEY_LENGTH,
            true
        );
        
        return ['key' => bin2hex($key), 'salt' => $salt];
    }
    
    /**
     * Verifica si una passphrase es correcta comparando contra el hash almacenado.
     * 
     * @param string $passphrase Passphrase a verificar.
     * @param string $storedHash Hash almacenado (formato: salt:hash).
     * @return bool True si la passphrase es correcta.
     */
    public static function verifyPassphrase(string $passphrase, string $storedHash): bool {
        $parts = explode(':', $storedHash, 3);
        if (count($parts) < 3) {
            return false;
        }
        
        $salt = $parts[0];
        $iterations = (int)$parts[1];
        $expectedHash = $parts[2];
        
        $computedHash = hash_pbkdf2(
            PBKDF2_ALGO,
            $passphrase,
            hex2bin($salt),
            $iterations,
            KEY_LENGTH,
            true
        );
        
        return hash_equals(hex2bin($expectedHash), $computedHash);
    }
    
    /**
     * Genera el hash de verificación para la passphrase maestra.
     * 
     * @param string $passphrase Passphrase maestra.
     * @return string Hash en formato salt:iteraciones:hash_hex.
     */
    public static function hashPassphrase(string $passphrase): string {
        $salt = bin2hex(random_bytes(SALT_LENGTH));
        $hash = hash_pbkdf2(
            PBKDF2_ALGO,
            $passphrase,
            hex2bin($salt),
            PBKDF2_ITERATIONS,
            KEY_LENGTH,
            true
        );
        
        return $salt . ':' . PBKDF2_ITERATIONS . ':' . bin2hex($hash);
    }
    
    /**
     * Cifra un texto plano con AES-256-GCM.
     * 
     * @param string $plaintext Texto a cifrar.
     * @param string $key Clave de cifrado (hex).
     * @return string Texto cifrado en formato base64:iv:tag.
     */
    public static function encrypt(string $plaintext, string $key): string {
        $iv = random_bytes(12); // 96 bits para GCM
        $tag = '';
        
        $ciphertext = openssl_encrypt(
            $plaintext,
            CIPHER,
            hex2bin($key),
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
            '',
            GCM_TAG_LENGTH
        );
        
        if ($ciphertext === false) {
            throw new RuntimeException('Error al cifrar: ' . openssl_error_string());
        }
        
        return base64_encode($ciphertext) . ':' . bin2hex($iv) . ':' . bin2hex($tag);
    }
    
    /**
     * Descifra un texto cifrado con AES-256-GCM.
     * 
     * @param string $data Texto cifrado en formato base64:iv:tag.
     * @param string $key Clave de cifrado (hex).
     * @return string|false Texto descifrado o false si falla.
     */
    public static function decrypt(string $data, string $key): string|false {
        $parts = explode(':', $data, 3);
        if (count($parts) < 3) {
            return false;
        }
        
        $ciphertext = base64_decode($parts[0]);
        $iv = hex2bin($parts[1]);
        $tag = hex2bin($parts[2]);
        
        $plaintext = openssl_decrypt(
            $ciphertext,
            CIPHER,
            hex2bin($key),
            OPENSSL_RAW_DATA,
            $iv,
            $tag
        );
        
        return $plaintext;
    }

    /**
     * Genera una contraseña aleatoria segura.
     * 
     * @param int $length Longitud de la contraseña.
     * @param bool $includeSpecial Incluir caracteres especiales.
     * @return string Contraseña generada.
     */
    public static function generatePassword(int $length = 20, bool $includeSpecial = true): string {
        $chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
        if ($includeSpecial) {
            $chars .= '!@#$%^&*()_-+=<>?';
        }
        
        $password = '';
        $max = mb_strlen($chars, '8bit') - 1;
        
        for ($i = 0; $i < $length; $i++) {
            $password .= $chars[random_int(0, $max)];
        }
        
        return $password;
    }
}
