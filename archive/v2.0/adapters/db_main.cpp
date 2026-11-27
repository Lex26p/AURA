#include "worker.hpp"
#include "db_manifest.hpp"
#ifdef AURA_DELAY_READER
#include <chrono>
#include <thread>
#endif

namespace {
worker::Reply run(const worker::Resource& file,const worker::Call& call) {
#ifdef AURA_DELAY_READER
    if(!call.query && call.operation!="add") std::this_thread::sleep_for(std::chrono::milliseconds(400));
#endif
    return worker::database(file,call,worker::Fault::AURA_WORKER_FAULT);
}
}
int main(int argc,char** argv) {
    return worker::serve(argc,argv,db_manifest,run);
}
