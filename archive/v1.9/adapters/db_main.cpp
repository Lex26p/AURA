#include "worker.hpp"
#include "db_manifest.hpp"

namespace {
worker::Reply run(const worker::Resource& file,const worker::Call& call) {
    return worker::database(file,call,worker::Fault::AURA_WORKER_FAULT);
}
}
int main(int argc,char** argv) {
    return worker::serve(argc,argv,db_manifest,run);
}
