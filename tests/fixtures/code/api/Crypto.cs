using System.Security.Cryptography;

class Crypto {
    void Weak() {
        var des = DES.Create();
        var tdes = TripleDES.Create();
        var rc2 = new RC2CryptoServiceProvider();
        var aes = Aes.Create();
        aes.Mode = CipherMode.ECB;
        var old = new System.Security.Cryptography.TripleDESCryptoServiceProvider();
    }

    void Strong(byte[] key) {
        var aes = Aes.Create();
        aes.Mode = CipherMode.CBC;
        var gcm = new AesGcm(key, 16);
    }
}
