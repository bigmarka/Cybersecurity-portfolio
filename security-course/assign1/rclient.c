#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#define FAIL -1

int OpenConnection(const char *hostname, int port)
{
    int sd;
    struct hostent *host;
    struct sockaddr_in addr;

    if ((host = gethostbyname(hostname)) == NULL)
    {
        fprintf(stderr, "%s: unknown host\n", hostname);
        exit(EXIT_FAILURE);
    }

    sd = socket(PF_INET, SOCK_STREAM, 0);
    if (sd < 0)
    {
        perror("Can't create socket");
        exit(EXIT_FAILURE);
    }

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    memcpy(&addr.sin_addr, host->h_addr_list[0], sizeof(addr.sin_addr));

    if (connect(sd, (struct sockaddr*)&addr, sizeof(addr)) != 0)
    {
        close(sd);
        perror("Connection failed");
        exit(EXIT_FAILURE);
    }

    return sd;
}

SSL_CTX* InitCTX(const char *CAfile, const char *CApath)
{
    // 1.
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL)
    {
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }
    // 2.
    SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    // 3.
    if(!SSL_CTX_load_verify_locations(ctx, CAfile, CApath)){
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    };
    SSL_CTX_set_verify(ctx , SSL_VERIFY_PEER, NULL);

    /* TODO:
     * 1. Create a new TLS client context (TLS_client_method)
     *    (OpenSSL >= 1.1 initializes itself, no SSL_library_init() etc. needed)
     * 2. Restrict the protocol to TLS 1.2
     *    (SSL_CTX_set_min_proto_version / SSL_CTX_set_max_proto_version)
     * 3. Load the CA certificate used to verify the server (SSL_CTX_load_verify_locations)
     * 4. Require a valid server certificate using SSL_CTX_set_verify with SSL_VERIFY_PEER
     */
    return ctx;
}

void LoadCertificates(SSL_CTX* ctx, char* CertFile, char* KeyFile)
{
    //the reason we are using SSL_FILETYPE_PEM is beacuse the files begin with
    // ----BEGIN CERTIFICATE---- which is a constant file form.
    if(SSL_CTX_use_certificate_file(ctx , CertFile , SSL_FILETYPE_PEM) <=0 ||
    SSL_CTX_use_PrivateKey_file(ctx , KeyFile , SSL_FILETYPE_PEM)<=0 ||
    !SSL_CTX_check_private_key(ctx)){
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    };
    /* TODO:
     * 1. Load client certificate using SSL_CTX_use_certificate_file
     * 2. Load client private key using SSL_CTX_use_PrivateKey_file
     * 3. Verify that private key matches certificate using SSL_CTX_check_private_key
     * On any failure: ERR_print_errors_fp(stderr) and exit
     */
}

int main(int argc, char *argv[])
{
    if (argc != 3)
    {
        printf("Usage: %s <hostname> <port>\n", argv[0]);
        exit(0);
    }

    char username[50];
    char password[50];
    char xml_message[256];
    char server_reply[1024];

    char *hostname = argv[1];
    int port = atoi(argv[2]);
    SSL_CTX *ctx = NULL;
    SSL *ssl;
    int server;

    /* TODO:
     * 1. Initialize SSL context using InitCTX
     * 2. Load client certificate and key using LoadCertificates
     */
    ctx = InitCTX("ca.crt" , NULL);
    LoadCertificates(ctx , "rclient.crt" , "rclient.key");

    server = OpenConnection(hostname, port);
    ssl = SSL_new(ctx);
    SSL_set_fd(ssl, server);

    /* TODO:
     * 1. Establish SSL connection using SSL_connect (print OpenSSL errors on failure)
     * 2. Print the negotiated protocol/cipher and the server certificate
     * 3. Ask the user to enter username and password
     * 4. Build the XML message dynamically, in exactly this format:
     *    <Body><UserName>%s</UserName><Password>%s</Password></Body>
     * 5. Send the XML message over SSL (SSL_write)
     * 6. Read the server response (SSL_read) and print it
     */

    if(SSL_connect(ssl) <=0){
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    };
    printf("SSL connection using %s / %s\n", SSL_get_version(ssl), SSL_get_cipher(ssl));
    X509 *cert = SSL_get_peer_certificate(ssl);
    if (cert != NULL) {
        char *line;
        printf("Server certificates:\n");
        line = X509_NAME_oneline(X509_get_subject_name(cert), 0, 0);
        printf("Subject: %s\n", line);
        free(line);

        line = X509_NAME_oneline(X509_get_issuer_name(cert), 0, 0);
        printf("Issuer: %s\n", line);
        free(line);

        X509_free(cert);
    } else {
        printf("No certificate found.\n");
    }
    printf("please enter your username: ");
    scanf("%49s", username);
    printf("please enter your password: ");
    scanf("%49s", password);
    snprintf(xml_message , sizeof(xml_message),
            "<Body><UserName>%s</UserName><Password>%s</Password></Body>",
                username , password);
    if(SSL_write(ssl , xml_message , strlen(xml_message))<=0){
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    };
    int bytes  = SSL_read(ssl ,server_reply , sizeof(server_reply) -1 );
    if(bytes <= 0){
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    };
    server_reply[bytes] = '\0';//string wasnt printing correctly..
    printf("Server response: %s\n", server_reply);

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(server);
    SSL_CTX_free(ctx);
    return 0;
}
