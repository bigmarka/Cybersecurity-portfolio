#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <ctype.h>

#define KEYLEN 32

int hex_value(char c);

int  scalar_enc(const char *hex, unsigned char out[KEYLEN]);

void write_hex(FILE *f, const char *label, unsigned char *buf, int len);


int main(int argc , char *argv[])
{

    if (sodium_init() < 0) {
        fprintf(stderr, "Error: libsodium could not be initialised\n");
        return EXIT_FAILURE;
    }
    char *out_path = NULL;
    char *context_id       = NULL;
    char *a_hex    = NULL;
    char *b_hex    = NULL;
    int opt;

    while ((opt = getopt(argc, argv, "ho:n:a:b:")) != -1) {
      switch (opt){
      case 'h':
        printf("-o path Path to the output file (required)\n"
               "-n '<_your_string_>' Your student number, used as the KDF context (required)\n"
               "-a hex Alice's private key (optional)\n"
               "-b hex Bob's private key (optional)\n");
        exit(0);
      case 'o':
        out_path = optarg;
        break;
      case 'n':
        context_id = optarg;
        break;
      case 'a':
        a_hex = optarg;
        break;
      case 'b':
        b_hex = optarg;
        break;
      default:
        fprintf(stderr,"Usage: %s -n '<_your_string_>' -o path [-a hex] [-b hex]\n" , argv[0]);
        return EXIT_FAILURE;
      }


    }

    if (optind < argc) {
      fprintf(stderr, "Unexpected argument: %s\n", argv[optind]);
      fprintf(stderr, "Usage: %s -n '<_your_string_>' -o path [-a hex] [-b hex]\n", argv[0]);
      return EXIT_FAILURE;
    }

    if(out_path == NULL || context_id == NULL){

      fprintf(stderr, "-o AND -n are required\n");
      return EXIT_FAILURE;

    }

    int l = strlen(context_id);
    if(l < 8){
      fprintf(stderr, "Invalid -n: supply at least eight digits\n");
      return EXIT_FAILURE;
    }

    for(int i=0; i<l; i++){

      if(!isdigit(context_id[i])){
        fprintf(stderr, "Invalid -n: supply decimal digits only\n");
        return EXIT_FAILURE;

      }

    }


    /* 1. Private keys: from -a / -b, or random. */
    unsigned char a[KEYLEN], b[KEYLEN];

    if (a_hex != NULL)
    {
      if (scalar_enc(a_hex, a) != 0) {
        fprintf(stderr, "Invalid -a: must be 1 to 64 hex digits\n");
        return EXIT_FAILURE;
      }
    }
    else
    {
      randombytes_buf(a, 32);
    }

    if (b_hex != NULL)
    {
      if (scalar_enc(b_hex, b) != 0)
      {
        fprintf(stderr, "Invalid -b: must be 1 to 64 hex digits\n");
        return EXIT_FAILURE;
      }
    }
    else
    {
      randombytes_buf(b, 32);
    }
    //write_hex(stdout, "Alice scalar", a, 32);

    /* 2. Public keys: A = a*G, B = b*G. */
    unsigned char A[KEYLEN], B[KEYLEN];
    crypto_scalarmult_base(A, a);
    crypto_scalarmult_base(B, b);

    /* 3. Shared secrets: Alice computes a*B, Bob computes b*A. */
    unsigned char S_A[KEYLEN], S_B[KEYLEN];
    if (crypto_scalarmult(S_A, a, B) != 0 || crypto_scalarmult(S_B, b, A) != 0) {
        fprintf(stderr, "Shared secret computation failed\n");
        return EXIT_FAILURE;
    }

    /* 4. Master key = BLAKE2b-256( S || A || B ). */
    unsigned char concat[96];
    memcpy(concat, S_A, 32); //or S_B its the exact same
    memcpy(concat + 32, A, 32);
    memcpy(concat + 64, B, 32);

    unsigned char master[32];
    crypto_generichash(master, 32, concat, 96, NULL, 0);

    /* 5. Two subkeys. Context = last 8 digits of the AM. */
    unsigned char enc_key[32], mac_key[32];
    crypto_kdf_derive_from_key(enc_key, 32, 1, context_id + (l - 8), master);
    crypto_kdf_derive_from_key(mac_key, 32, 2, context_id + (l - 8), master);

    /* Output file, nine lines. */
    FILE *f = fopen(out_path, "w");
    if (f == NULL) {
        fprintf(stderr, "Cannot open %s\n", out_path);
        return EXIT_FAILURE;
    }

    fprintf(f, "AM: %s\n", context_id);
    write_hex(f, "Alice Public Key", A, 32);
    write_hex(f, "Bob Public Key", B, 32);
    write_hex(f, "Shared Secret (Alice)", S_A, 32);
    write_hex(f, "Shared Secret (Bob)", S_B, 32);
    if (memcmp(S_A, S_B, 32) == 0)
        fprintf(f, "Shared secrets match!\n");
    else
        fprintf(f, "Shared secrets DO NOT match!\n");
    write_hex(f, "Master Key", master, 32);
    write_hex(f, "Encryption Key", enc_key, 32);
    write_hex(f, "MAC Key", mac_key, 32);

    fclose(f);
    return EXIT_SUCCESS;

}

int hex_value(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int scalar_enc(const char *hex, unsigned char out[KEYLEN])
{
    if (hex[0] == '0' && hex[1] == 'x')
        hex += 2;

    int len = strlen(hex);
    if (len == 0 || len > 64)
        return -1;

    memset(out, 0, 32);

    int k = 0;
    for (int pos = len - 1; pos >= 0; pos -= 2) {
        int lo = hex_value(hex[pos]);
        int hi = 0;
        if (pos > 0)
            hi = hex_value(hex[pos - 1]);
        if (lo < 0 || hi < 0)
            return -1;
        out[k] = hi * 16 + lo;
        k++;
    }
    return 0;
}

void write_hex(FILE *f, const char *label, unsigned char *buf, int len)
{

  fprintf(f, "%s: ", label);
  for (int i = 0; i < len; i++)
      fprintf(f, "%02x", buf[i]);
  fprintf(f, "\n");

}
