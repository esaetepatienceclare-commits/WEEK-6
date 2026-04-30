#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define TABLE_SIZE 256

// ================= RULE =================
typedef struct Rule {
    char src_ip[16];
    char dst_ip[16];
    int src_port;
    int dst_port;
    char protocol[5];
    char action[6];
    struct Rule *next;
} Rule;

// ================= PACKET =================
typedef struct {
    char src_ip[16];
    char dst_ip[16];
    int src_port;
    int dst_port;
    char protocol[5];
} Packet;

// ================= HASH =================
typedef struct HashNode {
    Rule *rule_list;
} HashNode;

HashNode* hash_table[TABLE_SIZE];

// ================= TRIE =================
typedef struct TrieNode {
    struct TrieNode *zero;
    struct TrieNode *one;
    int is_end;
    char action[6];
} TrieNode;

// ================= TRIE FUNCTIONS =================
TrieNode* create_node() {
    TrieNode *node = (TrieNode*)malloc(sizeof(TrieNode));
    node->zero = node->one = NULL;
    node->is_end = 0;
    node->action[0] = '\0';
    return node;
}

unsigned int ip_to_int(char *ip) {
    unsigned int a,b,c,d;
    sscanf(ip, "%u.%u.%u.%u", &a,&b,&c,&d);
    return (a<<24)|(b<<16)|(c<<8)|d;
}

void insert_prefix(TrieNode *root, char *ip, int prefix_len, char *action) {
    unsigned int val = ip_to_int(ip);
    TrieNode *cur = root;

    for (int i = 31; i >= 32 - prefix_len; i--) {
        int bit = (val >> i) & 1;

        if (bit == 0) {
            if (!cur->zero) cur->zero = create_node();
            cur = cur->zero;
        } else {
            if (!cur->one) cur->one = create_node();
            cur = cur->one;
        }
    }

    cur->is_end = 1;
    strcpy(cur->action, action);
}

char* search_trie(TrieNode *root, char *ip) {
    unsigned int val = ip_to_int(ip);
    TrieNode *cur = root;
    char *result = NULL;

    for (int i = 31; i >= 0; i--) {
        if (!cur) break;

        if (cur->is_end)
            result = cur->action;

        int bit = (val >> i) & 1;
        cur = (bit == 0) ? cur->zero : cur->one;
    }

    return result;
}

// ================= RULE =================
Rule* create_rule(char *a, char *b, int sp, int dp, char *proto, char *act) {
    Rule *r = malloc(sizeof(Rule));

    strcpy(r->src_ip, a);
    strcpy(r->dst_ip, b);
    r->src_port = sp;
    r->dst_port = dp;
    strcpy(r->protocol, proto);
    strcpy(r->action, act);

    r->next = NULL;
    return r;
}

// ================= HASH =================
unsigned int hash(char *protocol, int port) {
    unsigned int h = 0;
    for (int i = 0; protocol[i]; i++)
        h = h * 31 + protocol[i];
    return (h + port) % TABLE_SIZE;
}

void insert_rule_hash(Rule *r) {
    unsigned int idx = hash(r->protocol, r->dst_port);

    if (!hash_table[idx]) {
        hash_table[idx] = malloc(sizeof(HashNode));
        hash_table[idx]->rule_list = NULL;
    }

    r->next = hash_table[idx]->rule_list;
    hash_table[idx]->rule_list = r;
}

Rule* lookup_hash(Packet *p) {
    unsigned int idx = hash(p->protocol, p->dst_port);
    HashNode *bucket = hash_table[idx];

    if (!bucket) return NULL;

    Rule *cur = bucket->rule_list;
    while (cur) {
        if (strcmp(cur->protocol, p->protocol) == 0 &&
            cur->dst_port == p->dst_port) {
            return cur;
        }
        cur = cur->next;
    }
    return NULL;
}

// ================= LINEAR =================
Rule* linear_search(Rule *head, Packet *p) {
    while (head) {
        if (strcmp(head->protocol, p->protocol) == 0 &&
            head->dst_port == p->dst_port) {
            return head;
        }
        head = head->next;
    }
    return NULL;
}

// ================= GENERATE RULE FILE =================
void generate_rules_file() {
    FILE *fp = fopen("rules.txt", "w");

    for (int i = 0; i < 1000; i++) {
        fprintf(fp,
            "192.168.%d.%d 10.0.%d.%d %d %d tcp %s\n",
            i % 255, (i+1)%255,
            i % 255, (i+2)%255,
            1000+i, 80,
            (i % 2 == 0) ? "ALLOW" : "DENY"
        );
    }

    fclose(fp);
}

// ================= MAIN =================
int main() {

    printf("PROGRAM STARTED\n");

    memset(hash_table, 0, sizeof(hash_table));

    // TRIE SETUP
    TrieNode *root = create_node();
    insert_prefix(root, "192.168.0.0", 16, "ALLOW");
    insert_prefix(root, "192.168.1.0", 24, "DENY");
    insert_prefix(root, "10.0.0.0", 8, "ALLOW");

    generate_rules_file();

    FILE *fp = fopen("rules.txt", "r");
    if (!fp) {
        perror("file error");
        return 1;
    }

    printf("FILE OPENED SUCCESSFULLY\n");

    Rule *head = NULL;
    char line[100];
    int count = 0;

    while (fgets(line, sizeof(line), fp)) {
        char s1[16], s2[16], proto[5], act[6];
        int sp, dp;

        if (sscanf(line, "%15s %15s %d %d %4s %5s",
                   s1, s2, &sp, &dp, proto, act) == 6) {

            Rule *r = create_rule(s1, s2, sp, dp, proto, act);

            r->next = head;
            head = r;

            insert_rule_hash(r);
            count++;
        }
    }

    fclose(fp);

    printf("\nSUMMARY: Loaded %d rules\n", count);

    Packet pkt = {"192.168.0.1","10.0.0.2",1000,80,"tcp"};

    clock_t start, end;
    double t_linear, t_hash, t_trie;

    // HASH TEST
    printf("\n=== HASH TEST ===\n");
    start = clock();
    Rule *h = lookup_hash(&pkt);
    end = clock();
    t_hash = (double)(end - start)/CLOCKS_PER_SEC;

    if (h) printf("MATCH: %s\n", h->action);

    // LINEAR TEST
    printf("\n=== LINEAR TEST ===\n");
    start = clock();
    Rule *l = linear_search(head, &pkt);
    end = clock();
    t_linear = (double)(end - start)/CLOCKS_PER_SEC;

    if (l) printf("MATCH: %s\n", l->action);

    // TRIE TEST
    printf("\n=== TRIE TEST ===\n");
    start = clock();
    char *t = search_trie(root, pkt.src_ip);
    end = clock();
    t_trie = (double)(end - start)/CLOCKS_PER_SEC;

    if (t) printf("MATCH: %s\n", t);

    // FINAL COMPARISON
    printf("\n=== TIMING COMPARISON ===\n");
    printf("Linear : %f s\n", t_linear);
    printf("Hash   : %f s\n", t_hash);
    printf("Trie   : %f s\n", t_trie);

    return 0;
}