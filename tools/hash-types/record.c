// Built by generate.py with one hashcat module at a time. Stands in for hashcat's
// input_tokenizer() and prints, as JSON, the format the module describes to it.
// Returning an error makes the module stop, or try its next format.

#include "common.h"
#include "types.h"
#include "modules.h"
#include "bitops.h"
#include "convert.h"
#include "shared.h"
#include <stdio.h>
#include <string.h>
static void js(const char*s){putchar('"');for(;*s;s++){unsigned char c=*s;if(c=='"'||c=='\\')printf("\\%c",c);else if(c<32||c>126)printf("\\u%04x",c);else putchar(c);}putchar('"');}
int input_tokenizer (const u8 *b, const int l, hc_token_t *t){
  printf("{\"sigs\":[");
  int s=0; for(int i=0;i<t->token_cnt;i++) if(t->attr[i]&TOKEN_ATTR_VERIFY_SIGNATURE) s=1;
  if(s) for(int i=0;i<t->signatures_cnt;i++){if(i)putchar(',');js(t->signatures_buf[i]);}
  printf("],\"tok\":[");
  for(int i=0;i<t->token_cnt;i++){int a=t->attr[i];int f=a&TOKEN_ATTR_FIXED_LENGTH;
    printf("%s[%d,%d,%d,%d,%d]",i?",":"",a,f?t->len[i]:0,(a&TOKEN_ATTR_VERIFY_LENGTH)?t->len_min[i]:-1,(a&TOKEN_ATTR_VERIFY_LENGTH)?t->len_max[i]:-1,(f||i==t->token_cnt-1)?0:t->sep[i]);}
  printf("]}\n"); fflush(stdout); return PARSER_GLOBAL_LENGTH; }
int main(int c,char**v){ static char z[1<<20]; static hashconfig_t h; h.separator=':';
  h.opts_type = module_opts_type(&h,NULL,NULL);
  static salt_t salt; static hashinfo_t hi; static char d[4096],e[1<<22],k[1<<22];
  char *line=NULL; size_t n=0; ssize_t r;
  while((r=getline(&line,&n,stdin))>0){ if(line[r-1]=='\n')line[--r]=0; strcpy(z,line);
    module_hash_decode(&h,d,&salt,e,k,&hi,z,r);} return 0;}
