#include <iostream>
#include <vector>
#include <string>
#include <algorithm>
#include <cmath>
#include <future>
#include <chrono>

enum class ThreatTier {
    SAFE = 0,
    SUSPICIOUS = 1,
    CRITICAL = 2
};

struct FileRegistryNode {
    int file_id;
    std::string file_path;
    size_t file_size_bytes;
    int structural_anomalies; 
    int heuristic_score;       
    double computed_risk;
    ThreatTier mitigation_action;

    FileRegistryNode(int id, std::string path, size_t size, int anomalies, int heuristic)
        : file_id(id), file_path(path), file_size_bytes(size), 
          structural_anomalies(anomalies), heuristic_score(heuristic), 
          computed_risk(0.0), mitigation_action(ThreatTier::SAFE) {}

    bool operator<(const FileRegistryNode& other) const {
        return file_id < other.file_id;
    }
};

class ThreatAnalytics {
public:
    static double execute_deep_risk_calculation(size_t size, int anomalies, int heuristic) {
        if (size == 0) return 0.0;

        double log_size_multiplier = std::log1p(static_cast<double>(size)) * 1.5;
        double structural_vulnerability = std::pow(anomalies, 1.9) * 6.2;
        double behavioral_vulnerability = std::pow(heuristic, 1.6) * 4.8;

        double raw_score = ((structural_vulnerability + behavioral_vulnerability) / (log_size_multiplier + 1.0)) * 15.0;
        double sigmoid_scale = 1.0 / (1.0 + std::exp(-0.06 * (raw_score - 25.0)));
        
        return sigmoid_scale * 100.0;
    }

    static ThreatTier determine_mitigation_action(double risk_percentage) {
        if (risk_percentage >= 78.5) return ThreatTier::CRITICAL;
        if (risk_percentage >= 42.0) return ThreatTier::SUSPICIOUS;
        return ThreatTier::SAFE;
    }
};

class SecurityPipeline {
public:
    static int locate_node_by_id(const std::vector<FileRegistryNode>& registry, int target_file_id) {
        int low = 0;
        int high = static_cast<int>(registry.size()) - 1;

        while (low <= high) {
            int mid = low + ((high - low) >> 1); 

            if (registry[mid].file_id == target_file_id) {
                return mid;
            }
            if (registry[mid].file_id < target_file_id) {
                low = mid + 1;
            } else {
                high = mid - 1;
            }
        }
        return -1;
    }

    static void parallel_batch_scan(std::vector<FileRegistryNode>& registry) {
        size_t total_nodes = registry.size();
        if (total_nodes == 0) return;

        size_t hardware_threads = std::thread::hardware_concurrency();
        if (hardware_threads == 0) hardware_threads = 2;

        size_t chunk_size = (total_nodes + hardware_threads - 1) / hardware_threads;
        std::vector<std::future<void>> worker_threads;

        for (size_t i = 0; i < hardware_threads; ++i) {
            size_t start_idx = i * chunk_size;
            size_t end_idx = std::min(start_idx + chunk_size, total_nodes);

            if (start_idx >= total_nodes) break;

            worker_threads.push_back(std::async(std::launch::async, [&registry, start_idx, end_idx]() {
                for (size_t j = start_idx; j < end_idx; ++j) {
                    registry[j].computed_risk = ThreatAnalytics::execute_deep_risk_calculation(
                        registry[j].file_size_bytes, 
                        registry[j].structural_anomalies, 
                        registry[j].heuristic_score
                    );
                    registry[j].mitigation_action = ThreatAnalytics::determine_mitigation_action(registry[j].computed_risk);
                }
            }));
        }

        for (auto& task : worker_threads) {
            task.wait();
        }
    }
};

int main() {
    std::vector<FileRegistryNode> infrastructure_registry = {
        FileRegistryNode(5001, "/sys/kernel/core_init.sys", 1024800, 0, 1),
        FileRegistryNode(1022, "/user/downloads/unknown_patch.exe", 84500000, 14, 8), 
        FileRegistryNode(8950, "/drivers/network_adapter.dll", 256000, 1, 0),
        FileRegistryNode(2104, "/temp/.hidden_payload.sh", 4120, 22, 15),          
        FileRegistryNode(3055, "/apps/database/config.json", 12500, 0, 0),
        FileRegistryNode(7741, "/user/desktop/game_crack.zip", 4501200, 9, 11)      
    };

    std::sort(infrastructure_registry.begin(), infrastructure_registry.end());
    SecurityPipeline::parallel_batch_scan(infrastructure_registry);

    int targeted_file_id = 2104;
    int search_result_index = SecurityPipeline::locate_node_by_id(infrastructure_registry, targeted_file_id);

    if (search_result_index != -1) {
        const auto& detected_node = infrastructure_registry[search_result_index];
        std::cout << detected_node.file_id << " " 
                  << detected_node.computed_risk << " " 
                  << static_cast<int>(detected_node.mitigation_action) << std::endl;
    } else {
        std::cout << -1 << std::endl;
    }

    return 0;
}
