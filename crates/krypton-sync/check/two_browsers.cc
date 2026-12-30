// Loads the module like the browser does and lets two browsers share a folder.
// Usage: two-browsers <module> <folder that it may create and delete>

#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "krypton_sync.h"

namespace {

#define CHECK(condition)                                    \
  do {                                                      \
    if (!(condition)) {                                     \
      std::printf("line %d: %s\n", __LINE__, #condition);   \
      std::exit(1);                                         \
    }                                                       \
  } while (false)

const KsApi* api = nullptr;

KsBytes Bytes(std::string_view text) {
  return {reinterpret_cast<const uint8_t*>(text.data()), text.size()};
}

std::string Text(KsBytes bytes) {
  return bytes.size
             ? std::string(reinterpret_cast<const char*>(bytes.data), bytes.size)
             : std::string();
}

struct Essential {
  uint64_t id = 0;
  std::string url;
  bool operator==(const Essential&) const = default;
};

class Browser {
 public:
  Browser(std::string folder, std::string name)
      : folder_(std::move(folder)), name_(std::move(name)) {}
  ~Browser() {
    if (session_) {
      api->close(session_);
    }
  }

  void Start(std::string_view key) {
    Lists lists(*this);
    const KsHost host{this, Save, Apply, Report, ShouldStop};
    const KsSetup setup{Bytes(folder_), Bytes(name_), Bytes("windows"),
                        lists.browser};
    KsFailure failure{};
    if (!records.empty()) {
      std::vector<KsRecord> saved;
      for (const auto& [name, value] : records) {
        saved.push_back({Bytes(name), Bytes(value), false});
      }
      session_ = api->open(&host, &setup, saved.data(), saved.size(), &failure);
    } else if (key.empty()) {
      session_ = api->create(&host, &setup, &failure);
    } else {
      session_ = api->join(&host, &setup, Bytes(key), &failure);
    }
    problem = failure.problem;
  }

  void Restart() {
    api->close(session_);
    session_ = nullptr;
    offers_.clear();
    Start({});
    CHECK(session_);
  }

  void Add(std::string url) {
    essentials.push_back({next_id_++, std::move(url)});
    ++revision_;
  }

  void Settle() {
    {
      Lists lists(*this);
      CHECK(api->update(session_, &lists.browser));
    }
    CHECK(api->run(session_));
    while (!offers_.empty()) {
      const Offer offer = offers_.front();
      offers_.erase(offers_.begin());
      if (offer.expects != revision_) {
        CHECK(api->applied(session_, offer.number, nullptr));
        continue;
      }
      if (offer.has_essentials) {
        essentials = offer.essentials;
      }
      revision_ = offer.revision;
      applied_ = offer.number;
      Lists lists(*this);
      CHECK(api->applied(session_, offer.number, &lists.browser));
    }
  }

  void SaveKey() { CHECK(api->key_is_saved(session_)); }
  void Remove(std::string_view id) {
    CHECK(api->remove_device(session_, Bytes(id)));
  }

  std::map<std::string, std::string> records;
  std::vector<Essential> essentials;
  std::string recovery_key;
  std::vector<std::string> devices;
  uint32_t problem = KS_NO_PROBLEM;
  uint32_t phase = KS_SETTING_UP;
  bool is_current = false;
  bool saw_secret = false;

 private:
  struct Offer {
    uint64_t number = 0, expects = 0, revision = 0;
    bool has_essentials = false;
    std::vector<Essential> essentials;
  };

  struct Lists {
    explicit Lists(const Browser& owner) {
      setting = {10, Bytes("1")};
      settings = {1, &setting, 1};
      name = {2, Bytes("Home")};
      space = {1, &name, 1};
      urls.reserve(owner.essentials.size());
      for (const auto& essential : owner.essentials) {
        urls.push_back({2, Bytes(essential.url)});
        items.push_back({essential.id, &urls.back(), 1});
      }
      lists[0] = {KS_SETTINGS, 2, &settings, 1};
      lists[1] = {KS_SPACES, 2, &space, 1};
      lists[2] = {KS_ESSENTIALS, owner.next_id_, items.data(), items.size()};
      browser = {owner.revision_, owner.applied_, lists, 3};
    }
    KsField setting, name;
    KsItem settings, space;
    std::vector<KsField> urls;
    std::vector<KsItem> items;
    KsList lists[3];
    KsBrowser browser;
  };

  static bool Save(void* context, const KsRecord* puts, size_t put_count,
                   const KsBytes* deletes, size_t delete_count) {
    auto& self = *static_cast<Browser*>(context);
    for (size_t index = 0; index < delete_count; ++index) {
      self.records.erase(Text(deletes[index]));
    }
    for (size_t index = 0; index < put_count; ++index) {
      self.records[Text(puts[index].key)] = Text(puts[index].value);
      self.saw_secret |= puts[index].is_secret;
    }
    return true;
  }

  static void Apply(void* context, const KsApply* apply) {
    auto& self = *static_cast<Browser*>(context);
    Offer offer;
    offer.number = apply->number;
    offer.expects = apply->expects;
    offer.revision = apply->revision;
    for (size_t index = 0; index < apply->list_count; ++index) {
      const KsList& list = apply->lists[index];
      if (list.kind != KS_ESSENTIALS) {
        continue;
      }
      offer.has_essentials = true;
      for (size_t row = 0; row < list.item_count; ++row) {
        const KsItem& item = list.items[row];
        CHECK(item.field_count == 1 && item.fields[0].number == 2);
        offer.essentials.push_back({item.id, Text(item.fields[0].value)});
        self.next_id_ = (std::max)(self.next_id_, item.id + 1);
      }
    }
    self.offers_.push_back(std::move(offer));
  }

  static void Report(void* context, const KsReport* report) {
    auto& self = *static_cast<Browser*>(context);
    self.phase = report->phase;
    self.problem = report->problem;
    self.is_current = report->is_current;
    self.recovery_key = Text(report->recovery_key);
    self.devices.clear();
    for (size_t index = 0; index < report->device_count; ++index) {
      CHECK(report->devices[index].is_me == (index == 0));
      self.devices.push_back(Text(report->devices[index].id));
    }
  }

  static bool ShouldStop(void*) { return false; }

  std::string folder_, name_;
  KsSession* session_ = nullptr;
  std::vector<Offer> offers_;
  uint64_t revision_ = 1, applied_ = 0, next_id_ = 1;
};

}  // namespace

int main(int count, char** arguments) {
  CHECK(count == 3);
  const HMODULE module = LoadLibraryA(arguments[1]);
  CHECK(module);
  const auto get = reinterpret_cast<KsGetApi>(
      reinterpret_cast<void*>(GetProcAddress(module, "krypton_sync_get_api")));
  CHECK(get && !get(KRYPTON_SYNC_VERSION + 1));
  api = get(KRYPTON_SYNC_VERSION);
  CHECK(api && api->size == sizeof(KsApi));

  const std::filesystem::path folder = arguments[2];
  std::filesystem::create_directories(folder);
  std::string path;
  const auto found = [](void* context, KsBytes path, bool has_data) {
    CHECK(!has_data);
    *static_cast<std::string*>(context) = Text(path);
  };
  CHECK(api->look(Bytes(arguments[2]), &path, found));
  CHECK(!api->look(Bytes("Z:/not/there"), &path, found));

  Browser first(path, "First");
  first.Add("https://a.example/");
  first.Start({});
  CHECK(first.recovery_key.size() == 69 && first.saw_secret);
  const std::string key = first.recovery_key;
  first.SaveKey();
  first.Settle();
  CHECK(first.recovery_key.empty() && first.is_current && first.phase == KS_ON);

  Browser stranger(path, "Stranger");
  stranger.Start("not a key");
  CHECK(stranger.problem == KS_KEY_MISTYPED);

  Browser second(path, "Second");
  second.Add("https://b.example/");
  second.Start(key);
  second.Settle();
  CHECK(second.is_current && second.essentials.size() == 2);
  CHECK(second.essentials[0].url == "https://a.example/");

  first.Add("https://c.example/");
  first.Restart();
  first.Settle();
  second.Settle();
  CHECK(first.devices.size() == 2 && second.devices.size() == 2);
  CHECK(first.essentials.size() == 3 && second.essentials.size() == 3);

  first.Remove(first.devices[1]);
  CHECK(first.devices.size() == 1);
  second.Settle();
  CHECK(second.phase == KS_STOPPED && second.problem == KS_REMOVED);

  std::filesystem::remove_all(folder);
  std::printf("two browsers stay in step\n");
  return 0;
}
