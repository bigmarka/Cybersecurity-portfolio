#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
//helper func prototype
int get_tag_value(const char* body,const char* open_tag,const char* close_tag,char value[],int size);

#define FAIL -1

int OpenListener(int port) {
    int sd, on = 1;
    struct sockaddr_in addr;

    sd = socket(PF_INET, SOCK_STREAM, 0);
    if (sd < 0) {
        perror("Can't create socket");
        exit(EXIT_FAILURE);
    }

    /* Allow restarting the server immediately (avoids "Address already in use") */
    setsockopt(sd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (bind(sd, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        perror("Can't bind port");
        exit(EXIT_FAILURE);
    }

    if (listen(sd, 10) != 0) {
        perror("Can't configure listening port");
        exit(EXIT_FAILURE);
    }

    return sd;
}

SSL_CTX* InitServerCTX(void) {
    /* TODO:
     * 1. Create a new TLS server context (TLS_server_method) X
     *    (OpenSSL >= 1.1 initializes itself, no SSL_library_init() etc. needed)
     * 2. Restrict the protocol to TLS 1.2 X
     *    (SSL_CTX_set_min_proto_version / SSL_CTX_set_max_proto_version)
     * 3. Load the CA certificate used to verify clients (SSL_CTX_load_verify_locations) X
     * 4. Require a valid client certificate (mutual TLS) using SSL_CTX_set_verify X
     *    with SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT
     */
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());

    if (ctx == NULL) {
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }

   if( SSL_CTX_set_min_proto_version(ctx,TLS1_2_VERSION) != 1 || SSL_CTX_set_max_proto_version(ctx,TLS1_2_VERSION) !=1 ){
    ERR_print_errors_fp(stderr);
    exit(EXIT_FAILURE);
   }

   if(SSL_CTX_load_verify_locations(ctx,"ca.crt",NULL) !=1 ){
    ERR_print_errors_fp(stderr);
    exit(EXIT_FAILURE);
   }

   SSL_CTX_set_verify(ctx,SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,NULL);

    return ctx;
}

void LoadCertificates(SSL_CTX* ctx, char* CertFile, char* KeyFile) {
    /* TODO:
     * 1. Load server certificate using SSL_CTX_use_certificate_file X
     * 2. Load server private key using SSL_CTX_use_PrivateKey_file X
     * 3. Check that private key matches the certificate using SSL_CTX_check_private_key X
     * On any failure: ERR_print_errors_fp(stderr) and exit X
     */

    /*Set the certificate to be used.*/
    if(SSL_CTX_use_certificate_file(ctx,CertFile,SSL_FILETYPE_PEM) !=1 ){
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }

    /*Indicate the key file to be used*/
    if(SSL_CTX_use_PrivateKey_file(ctx,KeyFile,SSL_FILETYPE_PEM) != 1){
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }

    /*Make sure the key and certificate file match*/
    if(SSL_CTX_check_private_key(ctx) != 1){
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }




}

void ShowCerts(SSL* ssl) {
    /* TODO:
     * 1. Get client certificate (if any) using SSL_get1_peer_certificate
     * 2. Print Subject and Issuer names (X509_get_subject_name, X509_get_issuer_name,
     *    X509_NAME_oneline)
     * 3. Free the certificate with X509_free
     */

     X509 *cert = SSL_get1_peer_certificate(ssl);

     if(cert == NULL){
        printf("Missing Certificate\n");  /*to ERR_print den typwnei giati to missing cert den einai error ths SSL*/
        return;

     }

     X509_NAME *subj_name = X509_get_subject_name(cert);
     X509_NAME *issuer_name = X509_get_issuer_name(cert);

     int buffer_size = 1000;
     char *buffer = malloc(sizeof(char)*buffer_size);
     if (buffer == NULL){
        X509_free(cert);
        return;
    }
     X509_NAME_oneline(subj_name,buffer,buffer_size);
     printf("%s\n",buffer);

     X509_NAME_oneline(issuer_name,buffer,buffer_size);
     printf("%s\n",buffer);

     free(buffer);
     X509_free(cert);
}

void Servlet(SSL* ssl, const char* expected_user, const char* expected_password) {
    char buf[1024] = {0};
    int sd = SSL_get_fd(ssl);
    int bytes;

    if (SSL_accept(ssl) != 1) {
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }

    ShowCerts(ssl);

    bytes = SSL_read(ssl, buf, sizeof(buf) - 1);
    if (bytes <= 0) {
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }
    buf[bytes] = '\0';

    /* TODO:
     * 1. Parse XML from client message to extract UserName and Password
     * 2. Compare credentials to the values configured for this demo
     * 3. Send the XML response from the assignment if they match,
     *    otherwise send "Invalid Message"
     */
    char username[64];
    char password[64];
    const char *response = "<Body>"
                                "<Name>ECE Lab</Name>"
                                "<Year>2026</Year>"
                                "<Topic>Mutual TLS with OpenSSL</Topic>"
                                "<Author>Technical University of Crete</Author>"
                            "</Body>";

    if(get_tag_value(buf,"<UserName>","</UserName>",username,sizeof(username)) == 1 &&
       get_tag_value(buf,"<Password>","</Password>",password,sizeof(password)) == 1 &&
       strcmp(password, expected_password) == 0 &&
       strcmp(username, expected_user)==0)
    {
        if(SSL_write(ssl,response,strlen(response)) <= 0) {
            ERR_print_errors_fp(stderr);

        }
    }

    else
    {
        if(SSL_write(ssl,"Invalid Message\n",strlen("Invalid Message")) <= 0) {
            ERR_print_errors_fp(stderr);

        goto cleanup;
    }
}







cleanup:
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(sd);
}
/*Helper Function to extract UserName and Password from client message*/
int get_tag_value(const char* body,const char* open_tag,const char* close_tag,char value[],int size){

    const char* match = strstr(body, open_tag);
    if (match == NULL) return 0;

    const char* start = match + strlen(open_tag);

    const char* end = strstr(start,close_tag);
    if (end == NULL) return 0;

    int len = end - start;
    if (len < size){
        memcpy(value,start,len);
    }
    else{
        return 0;
    }

    value[len] = '\0';

    return 1;

}

int main(int argc, char *argv[]) {
    if (argc != 2) {
        printf("Usage: %s <port>\n", argv[0]);
        exit(0);
    }

    const char* expected_user = getenv("DEMO_TLS_USERNAME");
    const char* expected_password = getenv("DEMO_TLS_PASSWORD");
    if (!expected_user || !*expected_user || !expected_password || !*expected_password) {
        fprintf(stderr, "Set DEMO_TLS_USERNAME and DEMO_TLS_PASSWORD before starting the server.\n");
        return EXIT_FAILURE;
    }

    int port = atoi(argv[1]);
    SSL_CTX *ctx = NULL;


    ctx = InitServerCTX();
    LoadCertificates(ctx,"server.crt","server.key");


    int server = OpenListener(port);

    while (1) {
        struct sockaddr_in addr;
        socklen_t len = sizeof(addr);
        SSL *ssl = NULL;

        int client = accept(server, (struct sockaddr*)&addr, &len);
        if (client < 0) {
            perror("accept");
            continue;
        }
        printf("Connection from %s:%d\n", inet_ntoa(addr.sin_addr), ntohs(addr.sin_port));



        ssl = SSL_new(ctx);
        if(ssl == NULL){
            ERR_print_errors_fp(stderr);
            exit(EXIT_FAILURE);
        }
        if(SSL_set_fd(ssl,client) != 1){
            ERR_print_errors_fp(stderr);
            exit(EXIT_FAILURE);
        }
        Servlet(ssl, expected_user, expected_password);




        (void)ssl;
    }

    close(server);
    SSL_CTX_free(ctx);
}
