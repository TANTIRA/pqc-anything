namespace Shop;

class Hasher
{
    byte[] Hash(byte[] d) => MD5.HashData(d);
}
