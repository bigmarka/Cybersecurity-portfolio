#include <stdio.h>
#include <gmp.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#include <time.h>
#include <unistd.h>

static size_t key_bits_from_header(const char *header, const char *prefix)
{
    size_t prefix_length = strlen(prefix);
    if (strncmp(header, prefix, prefix_length) != 0) {
        return 0;
    }

    const char *bits = header + prefix_length;
    if (strcmp(bits, "1024\n") == 0) return 1024;
    if (strcmp(bits, "2048\n") == 0) return 2048;
    if (strcmp(bits, "4096\n") == 0) return 4096;
    return 0;
}

static void fill_signature_frame(unsigned char *frame, size_t block_size,
                                 const unsigned char *hash, size_t hash_length)
{
    frame[0] = 0x00;
    frame[1] = 0x5a;
    frame[2] = (unsigned char)(hash_length >> 8);
    frame[3] = (unsigned char)(hash_length & 0xff);

    memcpy(frame + 4, hash, hash_length);
    memset(frame + 4 + hash_length, 0xff, block_size - 4 - hash_length);
}

/* GMP allocation counters for the operation benchmarks. */
typedef struct {
    size_t current;
    size_t peak;
} GmpMemory;

static GmpMemory gmp_memory;

static void account_memory(size_t old_size, size_t new_size)
{
    gmp_memory.current -= old_size;
    gmp_memory.current += new_size;
    if (gmp_memory.current > gmp_memory.peak) {
        gmp_memory.peak = gmp_memory.current;
    }
}

static void *gmp_allocate(size_t size)
{
    void *ptr = malloc(size);
    if (ptr == NULL) {
        fputs("GMP memory allocation failed.\n", stderr);
        abort();
    }
    account_memory(0, size);
    return ptr;
}

static void *gmp_resize(void *ptr, size_t old_size, size_t new_size)
{
    void *resized = realloc(ptr, new_size);
    if (resized == NULL) {
        fputs("GMP memory allocation failed.\n", stderr);
        abort();
    }
    account_memory(old_size, new_size);
    return resized;
}

static void gmp_release(void *ptr, size_t size)
{
    account_memory(size, 0);
    free(ptr);
}

typedef struct {
    double seconds;
    size_t peak;
} Measurement;

/* Run one operation; the arithmetic below is shared by the CLI and -a. */
static int run_operation(char operation, size_t generation_bits,
                         const char *input_path, const char *output_path,
                         const char *key_path, const char *signature_path,
                         int use_crt, Measurement *measurement)
{
    unsigned char buffer[32];
    const char *public_key_path = key_path;
    const char *private_key_path = key_path;
    const char *ciphertext_path = input_path;
    const char *encrypted_output_path = output_path;
    const char *decrypted_output_path = output_path;
    const char *signature_output_path = output_path;
    int status = 1;
    const unsigned long e = 65537;
    mp_bitcnt_t half = generation_bits / 2;

    mpz_t p, q, n, sampled_value, seed, p_minus_1, q_minus_1, lambda, d, e_mpz;
    mpz_t dp, dq, q_inv;
    mpz_t n_from_file, e_from_file, private_n, private_d, private_p, private_q;
    gmp_randstate_t random_state;

    mpz_inits(p, q, n, sampled_value, seed, p_minus_1, q_minus_1,
            lambda, d, e_mpz, n_from_file, e_from_file,
            private_n, private_d, private_p, private_q,
            dp, dq, q_inv, NULL);

    gmp_randinit_default(random_state);
    if (operation == 'g') {
        randombytes_buf(buffer, sizeof buffer);
        mpz_import(seed, sizeof buffer, 1, 1, 1, 0, buffer);
        gmp_randseed(random_state, seed);
        mpz_set_ui(e_mpz, e);

        do {
            int have_p = 0;

            while (1) {
                mpz_urandomb(sampled_value, random_state, half - 1);
                mpz_setbit(sampled_value, half - 1);
                mpz_setbit(sampled_value, 0);

                if (mpz_probab_prime_p(sampled_value, 50) > 0) {
                    if (!have_p) {
                        mpz_set(p, sampled_value);
                        have_p = 1;
                    } else if (mpz_cmp(p, sampled_value) != 0) {
                        mpz_set(q, sampled_value);
                        break;
                    }
                }
            }

            mpz_mul(n, p, q);
            mpz_sub_ui(p_minus_1, p, 1);
            mpz_sub_ui(q_minus_1, q, 1);
            mpz_mul(lambda, p_minus_1, q_minus_1);
        } while (mpz_sizeinbase(n, 2) != generation_bits || mpz_gcd_ui(NULL, lambda, e) != 1);

        int ok = mpz_invert(d, e_mpz, lambda);
        if (ok == 0) {
            fprintf(stderr, "No modular inverse was found.\n");
        }

        if (!ok) goto cleanup;
        char public_path[256], private_path[256];
        snprintf(public_path, sizeof public_path, "%s/public_%zu.key", output_path ? output_path : ".", generation_bits);
        snprintf(private_path, sizeof private_path, "%s/private_%zu.key", output_path ? output_path : ".", generation_bits);
        FILE *public_output = fopen(public_path, "w");
        if (public_output == NULL) { perror(public_path); goto cleanup; }
        int public_written = gmp_fprintf(public_output,
            "RSA-PUBLIC-KEY %zu\nn: %Zx\ne: %Zx\n", generation_bits, n, e_mpz) >= 0;
        if (fclose(public_output) == EOF) public_written = 0;
        FILE *private_output = fopen(private_path, "w");
        if (private_output == NULL) { perror(private_path); goto cleanup; }
        int private_written = gmp_fprintf(private_output,
            "RSA-PRIVATE-KEY %zu\nn: %Zx\nd: %Zx\np: %Zx\nq: %Zx\n",
            generation_bits, n, d, p, q) >= 0;
        if (fclose(private_output) == EOF) private_written = 0;
        if (!public_written || !private_written) {
            fprintf(stderr, "Could not write generated keys.\n");
        } else {
            status = 0;
        }
        goto cleanup;
    }

    char header[31];
    char line[2048];

    /* 2. Παλιά τα headers και οι έλεγχοι περίμεναν πάντα 2048 bits. */
    size_t public_bits = 0, private_bits = 0;
    int public_ok = 0;
    FILE *fp = NULL;
    if (operation == 'e' || operation == 'v') {
        fp = fopen(public_key_path, "r");

        if (fp != NULL) {
            public_ok =
                fgets(header, sizeof header, fp) != NULL &&
                (public_bits = key_bits_from_header(header, "RSA-PUBLIC-KEY ")) != 0 &&
                fgets(line, sizeof line, fp) != NULL &&
                strncmp(line, "n: ", 3) == 0 &&
                mpz_set_str(n_from_file, line + 3, 16) == 0 &&
                fgets(line, sizeof line, fp) != NULL &&
                strncmp(line, "e: ", 3) == 0 &&
                mpz_set_str(e_from_file, line + 3, 16) == 0;

            fclose(fp);
        }

        if (!public_ok) {
            fprintf(stderr, "Could not read %s.\n", public_key_path);
        } else if (mpz_sizeinbase(n_from_file, 2) != public_bits) {
            fprintf(stderr, "Public key modulus has the wrong bit length.\n");
            public_ok = 0;
        }
        if (!public_ok || mpz_sgn(n_from_file) <= 0 || mpz_sgn(e_from_file) <= 0) goto cleanup;
    }

    int private_ok = 0;
    if (operation == 'd' || operation == 's') {
        fp = fopen(private_key_path, "r");

        if (fp != NULL) {
            private_ok =
                fgets(header, sizeof header, fp) != NULL &&
                (private_bits = key_bits_from_header(header, "RSA-PRIVATE-KEY ")) != 0 &&
                fgets(line, sizeof line, fp) != NULL &&
                strncmp(line, "n: ", 3) == 0 &&
                mpz_set_str(private_n, line + 3, 16) == 0 &&
                fgets(line, sizeof line, fp) != NULL &&
                strncmp(line, "d: ", 3) == 0 &&
                mpz_set_str(private_d, line + 3, 16) == 0 &&
                fgets(line, sizeof line, fp) != NULL &&
                strncmp(line, "p: ", 3) == 0 &&
                mpz_set_str(private_p, line + 3, 16) == 0 &&
                fgets(line, sizeof line, fp) != NULL &&
                strncmp(line, "q: ", 3) == 0 &&
                mpz_set_str(private_q, line + 3, 16) == 0;

            fclose(fp);
        }

        if (!private_ok) {
            fprintf(stderr, "Could not read %s.\n", private_key_path);
        } else {
            mpz_mul(sampled_value, private_p, private_q);

            if (mpz_sizeinbase(private_n, 2) != private_bits ||
                mpz_cmp(sampled_value, private_n) != 0) {
                fprintf(stderr, "Private key has an invalid modulus.\n");
                private_ok = 0;
            }
        }
        if (!private_ok || mpz_sgn(private_n) <= 0 || mpz_sgn(private_d) <= 0 ||
            mpz_cmp_ui(private_p, 1) <= 0 || mpz_cmp_ui(private_q, 1) <= 0) goto cleanup;
    }

    int encryption_ok = 0;

    if (operation == 'e' && public_ok) {
        FILE *input = fopen(input_path, "rb");

        if (input == NULL) {
            perror(input_path);
        } else {
            FILE *output = fopen(encrypted_output_path, "wb");

            if (output == NULL) {
                perror(encrypted_output_path);
            } else {
                size_t block_size = public_bits / 8;
                size_t chunk_size = block_size - 4;
                unsigned char chunk[chunk_size];
                unsigned char key_frame[block_size];
                mpz_t m, c;
                struct timespec start, end;
                gmp_memory.peak = gmp_memory.current;
                int clock_status = clock_gettime(CLOCK_MONOTONIC, &start);
                mpz_inits(m, c, NULL);
                encryption_ok = 1;

                while (1) {
                    size_t bytes_read = fread(chunk, 1, sizeof chunk, input);

                    if (ferror(input)) {
                        fprintf(stderr, "Could not read %s.\n", input_path);
                        encryption_ok = 0;
                        break;
                    }
                    if (bytes_read == 0) {
                        break;
                    }

                    key_frame[0] = 0x00;
                    key_frame[1] = 0x3a;
                    key_frame[2] = (unsigned char)(bytes_read >> 8);
                    key_frame[3] = (unsigned char)(bytes_read & 0xff);

                    memcpy(key_frame + 4, chunk, bytes_read);
                    memset(key_frame + 4 + bytes_read, 0xff,
                            sizeof key_frame - 4 - bytes_read);

                    mpz_import(m, sizeof key_frame, 1, 1, 1, 0, key_frame);

                    if (mpz_cmp(m, n_from_file) >= 0) {
                        fprintf(stderr, "Plaintext block must be smaller than n.\n");
                        encryption_ok = 0;
                        break;
                    }

                    mpz_powm(c, m, e_from_file, n_from_file);

                    unsigned char encrypted_block[block_size];
                    memset(encrypted_block, 0, sizeof encrypted_block);
                    size_t cipher_bytes = (mpz_sizeinbase(c, 2) + 7) / 8;

                    mpz_export(encrypted_block + sizeof encrypted_block - cipher_bytes,
                                NULL, 1, 1, 1, 0, c);

                    if (fwrite(encrypted_block, 1, sizeof encrypted_block, output)
                        != sizeof encrypted_block) {
                        fprintf(stderr, "Could not write the encrypted block.\n");
                        encryption_ok = 0;
                        break;
                    }
                }

                mpz_clears(m, c, NULL);

                if (fclose(output) == EOF) {
                    perror(encrypted_output_path);
                    encryption_ok = 0;
                }
                if (encryption_ok) {
                    int end_status = clock_gettime(CLOCK_MONOTONIC, &end);
                    size_t peak = gmp_memory.peak;
                    if (clock_status != 0 || end_status != 0) {
                        fprintf(stderr, "Could not measure encryption time.\n");
                        encryption_ok = 0;
                    } else {
                        double seconds = (double)(end.tv_sec - start.tv_sec) +
                            (double)(end.tv_nsec - start.tv_nsec) / 1e9;
                        if (measurement) *measurement = (Measurement){seconds, peak};
                    }
                }
            }

            fclose(input);
        }
    }

    int decryption_ok = 0;

    if (operation == 'd' && private_ok) {
        FILE *input = fopen(ciphertext_path, "rb");

        if (input == NULL) {
            perror(ciphertext_path);
        } else {
            FILE *output = fopen(decrypted_output_path, "wb");

            if (output == NULL) {
                perror(decrypted_output_path);
            } else {
                size_t block_size = private_bits / 8;
                unsigned char encrypted_block[block_size];
                mpz_t c, m, m_p, m_q, h;
                mpz_inits(c, m, NULL);
                struct timespec start, end;
                gmp_memory.peak = gmp_memory.current;
                int clock_status = clock_gettime(CLOCK_MONOTONIC, &start);
                decryption_ok = 1;

                if (use_crt) {
                    mpz_inits(m_p, m_q, h, NULL);

                    if (mpz_cmp_ui(private_p, 1) <= 0 ||
                        mpz_cmp_ui(private_q, 1) <= 0 ||
                        mpz_invert(q_inv, private_q, private_p) == 0) {
                        fprintf(stderr, "Invalid CRT factors in the private key.\n");
                        decryption_ok = 0;
                    } else {
                        mpz_sub_ui(p_minus_1, private_p, 1);
                        mpz_sub_ui(q_minus_1, private_q, 1);
                        mpz_mod(dp, private_d, p_minus_1);
                        mpz_mod(dq, private_d, q_minus_1);
                    }
                }

                size_t block_number = 0;
                while (decryption_ok) {
                    size_t bytes_read =
                        fread(encrypted_block, 1, sizeof encrypted_block, input);

                    if (ferror(input)) {
                        perror(ciphertext_path);
                        decryption_ok = 0;
                        break;
                    }
                    if (bytes_read == 0) {
                        break;
                    }

                    ++block_number;

                    if (bytes_read != sizeof encrypted_block) {
                        fprintf(stderr, "Incomplete encrypted block %zu.\n",
                                block_number);
                        decryption_ok = 0;
                        break;
                    }

                    mpz_import(c, sizeof encrypted_block, 1, 1, 1, 0,
                                encrypted_block);

                    if (mpz_cmp(c, private_n) >= 0) {
                        fprintf(stderr, "Encrypted block %zu is out of range.\n",
                                block_number);
                        decryption_ok = 0;
                        break;
                    }

                    if (use_crt) {
                        mpz_powm(m_p, c, dp, private_p);
                        mpz_powm(m_q, c, dq, private_q);

                        mpz_sub(h, m_p, m_q);
                        mpz_mul(h, h, q_inv);
                        mpz_mod(h, h, private_p);

                        mpz_mul(m, h, private_q);
                        mpz_add(m, m, m_q);
                    } else {
                        mpz_powm(m, c, private_d, private_n);
                    }
                    unsigned char frame[block_size];
                    memset(frame, 0, sizeof frame);
                    size_t frame_bytes = (mpz_sizeinbase(m, 2) + 7) / 8;

                    mpz_export(frame + sizeof frame - frame_bytes,
                                NULL, 1, 1, 1, 0, m);

                    size_t chunk_length = ((size_t)frame[2] << 8) | frame[3];

                    if (frame[0] != 0x00 || frame[1] != 0x3a ||
                        chunk_length > sizeof frame - 4) {
                        fprintf(stderr, "Invalid frame header in block %zu.\n",
                                block_number);
                        decryption_ok = 0;
                        break;
                    }

                    size_t padding = 4 + chunk_length;
                    while (padding < sizeof frame && frame[padding] == 0xff) {
                        ++padding;
                    }

                    if (padding != sizeof frame) {
                        fprintf(stderr, "Invalid padding in block %zu.\n",
                                block_number);
                        decryption_ok = 0;
                        break;
                    }

                    if (fwrite(frame + 4, 1, chunk_length, output) != chunk_length) {
                        perror(decrypted_output_path);
                        decryption_ok = 0;
                        break;
                    }
                }

                if (use_crt) {
                    mpz_clears(m_p, m_q, h, NULL);
                }
                mpz_clears(c, m, NULL);
                if (fclose(output) == EOF) {
                    perror(decrypted_output_path);
                    decryption_ok = 0;
                }
                if (decryption_ok) {
        if (clock_status != 0 || clock_gettime(CLOCK_MONOTONIC, &end) != 0) {
            fprintf(stderr, "Could not measure decryption time.\n");
            decryption_ok = 0;
        } else {
            double seconds = (double)(end.tv_sec - start.tv_sec) +
                            (double)(end.tv_nsec - start.tv_nsec) / 1e9;

            size_t peak = gmp_memory.peak;
            if (measurement) *measurement = (Measurement){seconds, peak};
                    }
                }
            }

            fclose(input);
        }
    }

/* Each operation hashes the input inside its own measurement. */
    for (int verifying = 0; verifying < 2; ++verifying) {
        if ((!verifying && operation != 's') || (verifying && operation != 'v')) {
            continue;
        }
        struct timespec start, end;
        gmp_memory.peak = gmp_memory.current;
        int clock_status = clock_gettime(CLOCK_MONOTONIC, &start);
        FILE *input = fopen(input_path, "rb");

        if (input == NULL) {
            perror(input_path);
        } else {
            unsigned char sha_chunk[4096];
            unsigned char hash[crypto_hash_sha256_BYTES];
            crypto_hash_sha256_state sha_state;
            crypto_hash_sha256_init(&sha_state);

            size_t sha_bytes;
            while ((sha_bytes = fread(sha_chunk, 1, sizeof sha_chunk, input)) != 0) {
                crypto_hash_sha256_update(&sha_state, sha_chunk, sha_bytes);
            }

            if (ferror(input)) {
                fprintf(stderr, "Could not read %s for SHA-256.\n", input_path);
            } else {
                crypto_hash_sha256_final(&sha_state, hash);

                char hash_hex[2 * sizeof hash + 1];
                for (size_t i = 0; i < sizeof hash; ++i) {
                    snprintf(hash_hex + 2 * i, 3, "%02x", (unsigned)hash[i]);
                }

                if (!verifying) {
                    unsigned char sig_frame[private_bits / 8];
                    fill_signature_frame(sig_frame, sizeof sig_frame, hash, sizeof hash);

                    mpz_t sig_message, signature;
                    mpz_inits(sig_message, signature, NULL);

                    mpz_import(sig_message, sizeof sig_frame, 1, 1, 1, 0,
                                sig_frame);
                    mpz_powm(signature, sig_message, private_d, private_n);

                    FILE *sig_output = fopen(signature_output_path, "w");
                    if (sig_output == NULL) {
                        perror(signature_output_path);
                    } else {
                        int signing_ok = 1;
                        if (gmp_fprintf(sig_output,
                                        "RSA-SIGNATURE %zu\nsha256: %s\ns: %Zx\n",
                                        private_bits, hash_hex, signature) < 0) {
                            fprintf(stderr, "Could not write %s.\n", signature_output_path);
                            signing_ok = 0;
                        }
                        if (fclose(sig_output) == EOF) {
                            perror(signature_output_path);
                            signing_ok = 0;
                        }
                        if (signing_ok) {
                            int end_status = clock_gettime(CLOCK_MONOTONIC, &end);
                            size_t peak = gmp_memory.peak;
                            if (clock_status != 0 || end_status != 0) {
                                fprintf(stderr, "Could not measure signing time.\n");
                            } else {
                                double seconds = (double)(end.tv_sec - start.tv_sec) +
                                    (double)(end.tv_nsec - start.tv_nsec) / 1e9;
                                if (measurement) *measurement = (Measurement){seconds, peak};
                                status = 0;
                            }
                        }
                    }

                    mpz_clears(sig_message, signature, NULL);
                }

                if (verifying) {
                    const char *result = "INVALID";
                    FILE *sig_input = fopen(signature_path, "r");

                    if (sig_input == NULL) {
                        perror(signature_path);
                    } else {
                        char hash_line[80];
                        mpz_t signature_from_file, recovered;
                        mpz_inits(signature_from_file, recovered, NULL);

                        if (fgets(header, sizeof header, sig_input) != NULL &&
                            key_bits_from_header(header, "RSA-SIGNATURE ") == public_bits &&
                            fgets(hash_line, sizeof hash_line, sig_input) != NULL &&
                            strncmp(hash_line, "sha256: ", 8) == 0 &&
                            strncmp(hash_line + 8, hash_hex, 2 * sizeof hash) == 0 &&
                            strcmp(hash_line + 8 + 2 * sizeof hash, "\n") == 0 &&
                            fgets(line, sizeof line, sig_input) != NULL &&
                            strncmp(line, "s: ", 3) == 0 &&
                            mpz_set_str(signature_from_file, line + 3, 16) == 0 &&
                            mpz_sgn(signature_from_file) >= 0 &&
                            mpz_cmp(signature_from_file, n_from_file) < 0) {
                            mpz_powm(recovered, signature_from_file,
                                    e_from_file, n_from_file);

                            size_t block_size = public_bits / 8;
                            unsigned char recovered_frame[block_size];
                            unsigned char sig_frame[block_size];
                            memset(recovered_frame, 0, sizeof recovered_frame);
                            fill_signature_frame(sig_frame, sizeof sig_frame,
                                                hash, sizeof hash);
                            size_t recovered_bytes =
                                (mpz_sizeinbase(recovered, 2) + 7) / 8;

                            mpz_export(recovered_frame + sizeof recovered_frame
                                                        - recovered_bytes,
                                        NULL, 1, 1, 1, 0, recovered);

                            if (memcmp(recovered_frame, sig_frame,
                                        sizeof sig_frame) == 0) {
                                result = "VALID";
                            }
                        }

                        int end_status = clock_gettime(CLOCK_MONOTONIC, &end);
                        size_t peak = gmp_memory.peak;
                        if (clock_status != 0 || end_status != 0) {
                            fprintf(stderr, "Could not measure verification time.\n");
                        } else {
                            double seconds = (double)(end.tv_sec - start.tv_sec) +
                                (double)(end.tv_nsec - start.tv_nsec) / 1e9;
                            if (measurement) *measurement = (Measurement){seconds, peak};
                            status = strcmp(result, "VALID") == 0 ? 0 : 2;
                        }
                        mpz_clears(signature_from_file, recovered, NULL);
                        fclose(sig_input);
                    }

                    if (!measurement) printf("Signature is %s\n", result);
                }
            }

            fclose(input);
        }
    }

    if (operation == 'e') status = encryption_ok ? 0 : 1;
    if (operation == 'd') status = decryption_ok ? 0 : 1;

cleanup:
    mpz_clears(p, q, n, sampled_value, seed, p_minus_1, q_minus_1,
                lambda, d, e_mpz, n_from_file, e_from_file, dp, dq, q_inv,
                private_n, private_d, private_p, private_q, NULL);
    gmp_randclear(random_state);

    return status;
}
/* -a keeps generated keys and intermediate files in its own temporary folder. */
static int performance(const char *input_path, const char *output_path)
{
    char directory[] = "/tmp/rsa_assign_2_XXXXXX";
    if (mkdtemp(directory) == NULL) { perror("mkdtemp"); return 1; }
    char public_path[256], private_path[256], ciphertext[256], plaintext[256], signature[256];
    snprintf(ciphertext, sizeof ciphertext, "%s/out.enc", directory);
    snprintf(plaintext, sizeof plaintext, "%s/out.txt", directory);
    snprintf(signature, sizeof signature, "%s/out.sig", directory);
    FILE *report = fopen(output_path, "w");
    if (report == NULL) { perror(output_path); rmdir(directory); return 1; }
    const size_t lengths[] = {1024, 2048, 4096};
    int status = 0;
    for (size_t i = 0; i < 3; ++i) {
        size_t bits = lengths[i];
        Measurement encryption, plain, crt, signing, verification;
        snprintf(public_path, sizeof public_path, "%s/public_%zu.key", directory, bits);
        snprintf(private_path, sizeof private_path, "%s/private_%zu.key", directory, bits);
        if (run_operation('g', bits, NULL, directory, NULL, NULL, 0, NULL) ||
            run_operation('e', 0, input_path, ciphertext, public_path, NULL, 0, &encryption) ||
            run_operation('d', 0, ciphertext, plaintext, private_path, NULL, 0, &plain)) {
            status = 1;
        }
        /* Check both decryption methods against the original input. */
        for (int method = 0; !status && method < 2; ++method) {
            if (method == 1 && run_operation('d', 0, ciphertext, plaintext,
                                            private_path, NULL, 1, &crt)) {
                status = 1;
                break;
            }
            FILE *original = fopen(input_path, "rb");
            FILE *decoded = fopen(plaintext, "rb");
            if (!original || !decoded) {
                status = 1;
            } else {
                int a, b;
                do {
                    a = fgetc(original);
                    b = fgetc(decoded);
                    if (a != b) { status = 1; break; }
                } while (a != EOF);
                if (ferror(original) || ferror(decoded)) status = 1;
            }
            if (original) fclose(original);
            if (decoded) fclose(decoded);
        }
        if (!status &&
            (run_operation('s', 0, input_path, signature, private_path, NULL, 0, &signing) ||
            run_operation('v', 0, input_path, NULL, public_path, signature, 0, &verification))) {
            status = 1;
        }
        if (!status && fprintf(report,
            "Key Length: %zu bits\n"
            "Encryption Time: %.4fs\nDecryption Time: %.4fs\n"
            "Decryption Time (CRT): %.4fs\nSigning Time: %.4fs\nVerification Time: %.4fs\n"
            "Peak Memory Usage (Encryption): %zu bytes\n"
            "Peak Memory Usage (Decryption): %zu bytes\n"
            "Peak Memory Usage (Decryption, CRT): %zu bytes\n"
            "Peak Memory Usage (Signing): %zu bytes\n"
            "Peak Memory Usage (Verification): %zu bytes\n%s",
            bits, encryption.seconds, plain.seconds, crt.seconds, signing.seconds,
            verification.seconds, encryption.peak, plain.peak, crt.peak, signing.peak,
            verification.peak, i < 2 ? "\n" : "") < 0) status = 1;
        unlink(public_path);
        unlink(private_path);
        if (status) break;
    }
    if (fclose(report) == EOF) status = 1;
    unlink(ciphertext);
    unlink(plaintext);
    unlink(signature);
    rmdir(directory);
    if (status) fprintf(stderr, "Performance analysis failed.\n");
    return status;
}

int main(int argc, char *argv[])
{
    if (sodium_init() < 0) {
        fprintf(stderr, "Error: libsodium could not be initialised\n");
        return EXIT_FAILURE;
    }
    char *input_path = NULL;
    char *out_path = NULL;
    char *key_path = NULL;
    char *signature_path = NULL;
    char *performance_path = NULL;
    size_t generation_bits = 0;
    int operation = 0, operations = 0;
    int opt;

    while ((opt = getopt(argc, argv, "hi:o:k:g:edsv:a:")) != -1) {
        switch (opt) {
        case 'h':
            printf("-i path Path to the input file\n"
                   "-o path Path to the output file\n"
                   "-k path Path to the key file\n"
                   "-g length Generate a key pair (1024, 2048 or 4096)\n"
                   "-e Encrypt input with a public key\n"
                   "-d Decrypt input with a private key\n"
                   "-s Sign input with a private key\n"
                   "-v path Verify the signature against input\n"
                   "-a path Performance analysis (requires -i)\n"
                   "-h This help message\n");
            return EXIT_SUCCESS;
        case 'i': input_path = optarg; break;
        case 'o': out_path = optarg; break;
        case 'k': key_path = optarg; break;
        case 'g':
            if (strcmp(optarg, "1024") == 0) generation_bits = 1024;
            else if (strcmp(optarg, "2048") == 0) generation_bits = 2048;
            else if (strcmp(optarg, "4096") == 0) generation_bits = 4096;
            else {
                fprintf(stderr, "-g requires 1024, 2048 or 4096\n");
                return EXIT_FAILURE;
            }
            operation = opt; ++operations; break;
        case 'e': case 'd': case 's':
            operation = opt; ++operations; break;
        case 'v':
            signature_path = optarg;
            operation = opt; ++operations; break;
        case 'a':
            performance_path = optarg;
            operation = opt; ++operations; break;
        default:
            fprintf(stderr, "Usage: %s -h for help\n", argv[0]);
            return EXIT_FAILURE;
        }
    }
    if (optind < argc) {
        fprintf(stderr, "Unexpected argument: %s\n", argv[optind]);
        return EXIT_FAILURE;
    }
    if (operations != 1) {
        fprintf(stderr, "Choose exactly one of -g, -e, -d, -s, -v, -a\n");
        return EXIT_FAILURE;
    }
    if ((operation == 'e' || operation == 'd' || operation == 's') &&
        (!input_path || !out_path || !key_path)) {
        fprintf(stderr, "-i, -o and -k are required\n");
        return EXIT_FAILURE;
    }
    if (operation == 'v' && (!input_path || !key_path)) {
        fprintf(stderr, "-v requires -i and -k\n");
        return EXIT_FAILURE;
    }
    if (operation == 'a' && !input_path) {
        fprintf(stderr, "-a requires -i\n");
        return EXIT_FAILURE;
    }
    if ((operation == 'g' && (input_path || out_path || key_path)) ||
        (operation == 'a' && (out_path || key_path)) ||
        (operation == 'v' && out_path)) {
        fprintf(stderr, "Arguments do not apply to the selected operation\n");
        return EXIT_FAILURE;
    }
    mp_set_memory_functions(gmp_allocate, gmp_resize, gmp_release);
    if (operation == 'a') return performance(input_path, performance_path);
    return run_operation(operation, generation_bits, input_path, out_path,
                        key_path, signature_path, 1, NULL);

}
