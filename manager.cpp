#include <windows.h>
#include <lm.h>
#include <sddl.h>
#include <iostream>
#include <vector>
#include <string>

#pragma comment(lib, "netapi32.lib")
#pragma comment(lib, "advapi32.lib")

// Типы функций для динамической загрузки
typedef NET_API_STATUS (NET_API_FUNCTION *NETUSERENUM)(
    LPCWSTR servername,
    DWORD level,
    DWORD filter,
    DWORD prefmaxlen,
    LPDWORD entriesread,
    LPDWORD totalentries,
    PDWORD_PTR resume_handle
);

typedef NET_API_STATUS (NET_API_FUNCTION *NETGROUPENUM)(
    LPCWSTR servername,
    DWORD level,
    DWORD prefmaxlen,
    LPDWORD entriesread,
    LPDWORD totalentries,
    PDWORD_PTR resumehandle
);

typedef BOOL (WINAPI *OPENPROCESSTOKEN)(
    HANDLE ProcessHandle,
    DWORD DesiredAccess,
    PHANDLE TokenHandle
);

typedef BOOL (WINAPI *LOOKUPPRIVILEGEVALUE)(
    LPCWSTR lpSystemName,
    LPCWSTR lpName,
    PLUID lpLuid
);

typedef BOOL (WINAPI *LOOKUPPRIVILEGENAMEW)(
    LPCWSTR lpSystemName,
    PLUID lpLuid,
    LPWSTR lpName,
    LPDWORD cchName
);

typedef BOOL (WINAPI *ADJUSTTOKENPRIVILEGES)(
    HANDLE TokenHandle,
    BOOL DisableAllPrivileges,
    PTOKEN_PRIVILEGES NewState,
    DWORD BufferLength,
    PTOKEN_PRIVILEGES PreviousState,
    PDWORD ReturnLength
);

typedef BOOL (WINAPI *CONVERTSIDTOSTRINGSIDW)(
    PSID Sid,
    LPWSTR *StringSid
);

// Класс для управления привилегиями
class PrivilegeManager {
private:
    HMODULE hAdvapi32;
    OPENPROCESSTOKEN OpenProcessTokenFunc;
    LOOKUPPRIVILEGEVALUE LookupPrivilegeValueFunc;
    ADJUSTTOKENPRIVILEGES AdjustTokenPrivilegesFunc;
    
public:
    PrivilegeManager() {
        hAdvapi32 = LoadLibraryW(L"advapi32.dll");
        if (hAdvapi32) {
            OpenProcessTokenFunc = (OPENPROCESSTOKEN)GetProcAddress(hAdvapi32, "OpenProcessToken");
            LookupPrivilegeValueFunc = (LOOKUPPRIVILEGEVALUE)GetProcAddress(hAdvapi32, "LookupPrivilegeValueW");
            AdjustTokenPrivilegesFunc = (ADJUSTTOKENPRIVILEGES)GetProcAddress(hAdvapi32, "AdjustTokenPrivileges");
        }
    }
    
    ~PrivilegeManager() {
        if (hAdvapi32) FreeLibrary(hAdvapi32);
    }
    
    bool EnablePrivilege(const wchar_t* privilegeName) {
        if (!OpenProcessTokenFunc || !LookupPrivilegeValueFunc || !AdjustTokenPrivilegesFunc)
            return false;
            
        HANDLE hToken;
        if (!OpenProcessTokenFunc(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken))
            return false;
            
        LUID luid;
        if (!LookupPrivilegeValueFunc(NULL, privilegeName, &luid)) {
            CloseHandle(hToken);
            return false;
        }
        
        TOKEN_PRIVILEGES tp;
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        
        BOOL result = AdjustTokenPrivilegesFunc(hToken, FALSE, &tp, sizeof(TOKEN_PRIVILEGES), NULL, NULL);
        CloseHandle(hToken);
        
        return result && GetLastError() == ERROR_SUCCESS;
    }
};

// Класс для работы с пользователями
class UserManager {
private:
    HMODULE hNetapi32;
    NETUSERENUM NetUserEnumFunc;
    CONVERTSIDTOSTRINGSIDW ConvertSidToStringSidFunc;
    
public:
    UserManager() {
        hNetapi32 = LoadLibraryW(L"netapi32.dll");
        if (hNetapi32) {
            NetUserEnumFunc = (NETUSERENUM)GetProcAddress(hNetapi32, "NetUserEnum");
        }
        
        HMODULE hAdvapi32 = LoadLibraryW(L"advapi32.dll");
        if (hAdvapi32) {
            ConvertSidToStringSidFunc = (CONVERTSIDTOSTRINGSIDW)GetProcAddress(hAdvapi32, "ConvertSidToStringSidW");
        }
    }
    
    ~UserManager() {
        if (hNetapi32) FreeLibrary(hNetapi32);
    }
    
    void ListUsers() {
        if (!NetUserEnumFunc) {
            std::wcout << L"NetUserEnum не доступен" << std::endl;
            return;
        }
        
        DWORD entriesRead = 0;
        DWORD totalEntries = 0;
        DWORD_PTR resumeHandle = 0;
        
        LPUSER_INFO_0 pUserInfo = NULL;
        
        NET_API_STATUS status = NetUserEnumFunc(
            NULL, // локальная машина
            0,    // уровень 0 - только имена
            FILTER_NORMAL_ACCOUNT,
            MAX_PREFERRED_LENGTH,
            &entriesRead,
            &totalEntries,
            &resumeHandle
        );
        
        if (status == NERR_Success && entriesRead > 0) {
            std::wcout << L"\n=== ПОЛЬЗОВАТЕЛИ ===\n";
            for (DWORD i = 0; i < entriesRead; i++) {
                std::wcout << L"Имя: " << pUserInfo[i].usri0_name << std::endl;
                
                // Получаем дополнительную информацию о пользователе
                LPUSER_INFO_3 pUserInfo3 = NULL;
                NET_API_STATUS status3 = NetUserGetInfo(NULL, pUserInfo[i].usri0_name, 3, (LPBYTE*)&pUserInfo3);
                
                if (status3 == NERR_Success && pUserInfo3) {
                    // Выводим SID
                    if (ConvertSidToStringSidFunc && pUserInfo3->usri3_user_sid) {
                        LPWSTR sidString = NULL;
                        if (ConvertSidToStringSidFunc(pUserInfo3->usri3_user_sid, &sidString)) {
                            std::wcout << L"  SID: " << sidString << std::endl;
                            LocalFree(sidString);
                        }
                    }
                    
                    // Статус учетной записи
                    std::wcout << L"  Статус: " 
                               << ((pUserInfo3->usri3_flags & UF_ACCOUNTDISABLE) ? L"Отключен" : L"Активен")
                               << std::endl;
                    
                    NetApiBufferFree(pUserInfo3);
                }
                std::wcout << L"------------------------" << std::endl;
            }
            NetApiBufferFree(pUserInfo);
        }
    }
    
    bool AddUser(const wchar_t* username, const wchar_t* password) {
        USER_INFO_1 ui;
        ui.usri1_name = (LPWSTR)username;
        ui.usri1_password = (LPWSTR)password;
        ui.usri1_priv = USER_PRIV_USER;
        ui.usri1_home_dir = NULL;
        ui.usri1_comment = NULL;
        ui.usri1_flags = UF_SCRIPT | UF_NORMAL_ACCOUNT;
        ui.usri1_script_path = NULL;
        
        DWORD error = 0;
        NET_API_STATUS status = NetUserAdd(NULL, 1, (LPBYTE)&ui, &error);
        
        if (status == NERR_Success) {
            std::wcout << L"Пользователь " << username << L" успешно создан" << std::endl;
            return true;
        } else {
            std::wcout << L"Ошибка создания пользователя: " << status << std::endl;
            return false;
        }
    }
    
    bool DeleteUser(const wchar_t* username) {
        NET_API_STATUS status = NetUserDel(NULL, username);
        
        if (status == NERR_Success) {
            std::wcout << L"Пользователь " << username << L" удален" << std::endl;
            return true;
        } else {
            std::wcout << L"Ошибка удаления пользователя: " << status << std::endl;
            return false;
        }
    }
    
    bool SetUserAccountState(const wchar_t* username, bool enable) {
        LPUSER_INFO_1008 pUserInfo1008 = NULL;
        NET_API_STATUS status = NetUserGetInfo(NULL, username, 1008, (LPBYTE*)&pUserInfo1008);
        
        if (status != NERR_Success) {
            std::wcout << L"Не удалось получить информацию о пользователе" << std::endl;
            return false;
        }
        
        DWORD oldFlags = pUserInfo1008->usri1008_flags;
        DWORD newFlags = oldFlags;
        
        if (enable) {
            newFlags &= ~UF_ACCOUNTDISABLE;
        } else {
            newFlags |= UF_ACCOUNTDISABLE;
        }
        
        USER_INFO_1008 ui1008;
        ui1008.usri1008_flags = newFlags;
        
        status = NetUserSetInfo(NULL, username, 1008, (LPBYTE)&ui1008, NULL);
        NetApiBufferFree(pUserInfo1008);
        
        if (status == NERR_Success) {
            std::wcout << L"Учетная запись " << username << L" "
                      << (enable ? L"включена" : L"отключена") << std::endl;
            return true;
        }
        
        return false;
    }
};

// Класс для работы с группами
class GroupManager {
private:
    HMODULE hNetapi32;
    NETGROUPENUM NetGroupEnumFunc;
    
public:
    GroupManager() {
        hNetapi32 = LoadLibraryW(L"netapi32.dll");
        if (hNetapi32) {
            NetGroupEnumFunc = (NETGROUPENUM)GetProcAddress(hNetapi32, "NetGroupEnum");
        }
    }
    
    ~GroupManager() {
        if (hNetapi32) FreeLibrary(hNetapi32);
    }
    
    void ListGroups() {
        if (!NetGroupEnumFunc) {
            std::wcout << L"NetGroupEnum не доступен" << std::endl;
            return;
        }
        
        DWORD entriesRead = 0;
        DWORD totalEntries = 0;
        DWORD_PTR resumeHandle = 0;
        
        LPGROUP_INFO_0 pGroupInfo = NULL;
        
        NET_API_STATUS status = NetGroupEnumFunc(
            NULL,
            0,
            MAX_PREFERRED_LENGTH,
            &entriesRead,
            &totalEntries,
            &resumeHandle
        );
        
        if (status == NERR_Success && entriesRead > 0) {
            std::wcout << L"\n=== ГРУППЫ ===\n";
            for (DWORD i = 0; i < entriesRead; i++) {
                std::wcout << L"Имя группы: " << pGroupInfo[i].grpi0_name << std::endl;
                
                // Получаем членов группы
                LPLOCALGROUP_MEMBERS_INFO_1 pMembers = NULL;
                DWORD membersRead = 0;
                DWORD totalMembers = 0;
                
                NET_API_STATUS statusMembers = NetLocalGroupGetMembers(
                    NULL,
                    pGroupInfo[i].grpi0_name,
                    1,
                    (LPBYTE*)&pMembers,
                    MAX_PREFERRED_LENGTH,
                    &membersRead,
                    &totalMembers,
                    NULL
                );
                
                if (statusMembers == NERR_Success && membersRead > 0) {
                    std::wcout << L"  Члены группы:" << std::endl;
                    for (DWORD j = 0; j < membersRead; j++) {
                        std::wcout << L"    - " << pMembers[j].lgrmi1_name << std::endl;
                    }
                    NetApiBufferFree(pMembers);
                }
                
                std::wcout << L"------------------------" << std::endl;
            }
            NetApiBufferFree(pGroupInfo);
        }
    }
    
    bool AddGroup(const wchar_t* groupName) {
        LOCALGROUP_INFO_1 gi;
        gi.lgrpi1_name = (LPWSTR)groupName;
        gi.lgrpi1_comment = NULL;
        
        DWORD error = 0;
        NET_API_STATUS status = NetLocalGroupAdd(NULL, 1, (LPBYTE)&gi, &error);
        
        if (status == NERR_Success) {
            std::wcout << L"Группа " << groupName << L" успешно создана" << std::endl;
            return true;
        } else {
            std::wcout << L"Ошибка создания группы: " << status << std::endl;
            return false;
        }
    }
    
    bool DeleteGroup(const wchar_t* groupName) {
        NET_API_STATUS status = NetLocalGroupDel(NULL, groupName);
        
        if (status == NERR_Success) {
            std::wcout << L"Группа " << groupName << L" удалена" << std::endl;
            return true;
        } else {
            std::wcout << L"Ошибка удаления группы: " << status << std::endl;
            return false;
        }
    }
    
    bool AddUserToGroup(const wchar_t* userName, const wchar_t* groupName) {
        LOCALGROUP_MEMBERS_INFO_0 member;
        member.lgrmi0_sid = NULL; // В реальном коде нужно получить SID пользователя
        
        // Упрощенный вариант - используем NetLocalGroupAddMembers с именем
        // В полноценной реализации нужно получить SID пользователя
        
        std::wcout << L"Добавление пользователя " << userName 
                  << L" в группу " << groupName << L" (требуется реализация получения SID)" 
                  << std::endl;
        
        return false;
    }
};

// Функция для демонстрации меню
void ShowMenu() {
    std::wcout << L"\n=== УПРАВЛЕНИЕ ПОЛЬЗОВАТЕЛЯМИ И ГРУППАМИ ===\n";
    std::wcout << L"1. Показать всех пользователей\n";
    std::wcout << L"2. Показать все группы\n";
    std::wcout << L"3. Добавить пользователя\n";
    std::wcout << L"4. Удалить пользователя\n";
    std::wcout << L"5. Включить/отключить пользователя\n";
    std::wcout << L"6. Добавить группу\n";
    std::wcout << L"7. Удалить группу\n";
    std::wcout << L"8. Включить привилегию SeDebugPrivilege (для отладки)\n";
    std::wcout << L"0. Выход\n";
    std::wcout << L"Выберите действие: ";
}

int main() {
    // Инициализируем менеджеры
    UserManager userManager;
    GroupManager groupManager;
    PrivilegeManager privilegeManager;
    
    // Устанавливаем локаль для вывода Unicode
    _wsetlocale(LC_ALL, L"Russian");
    
    std::wcout << L"Программа управления учетными записями Windows\n";
    std::wcout << L"Запуск от имени администратора рекомендуется!\n";
    
    int choice = -1;
    while (choice != 0) {
        ShowMenu();
        std::wcin >> choice;
        std::wcin.ignore(); // очищаем буфер
        
        switch (choice) {
            case 1:
                userManager.ListUsers();
                break;
                
            case 2:
                groupManager.ListGroups();
                break;
                
            case 3: {
                wchar_t username[256], password[256];
                std::wcout << L"Введите имя пользователя: ";
                std::wcin.getline(username, 256);
                std::wcout << L"Введите пароль: ";
                std::wcin.getline(password, 256);
                userManager.AddUser(username, password);
                break;
            }
                
            case 4: {
                wchar_t username[256];
                std::wcout << L"Введите имя пользователя для удаления: ";
                std::wcin.getline(username, 256);
                userManager.DeleteUser(username);
                break;
            }
                
            case 5: {
                wchar_t username[256];
                int state;
                std::wcout << L"Введите имя пользователя: ";
                std::wcin.getline(username, 256);
                std::wcout << L"Включить (1) или отключить (0): ";
                std::wcin >> state;
                std::wcin.ignore();
                userManager.SetUserAccountState(username, state == 1);
                break;
            }
                
            case 6: {
                wchar_t groupname[256];
                std::wcout << L"Введите имя группы: ";
                std::wcin.getline(groupname, 256);
                groupManager.AddGroup(groupname);
                break;
            }
                
            case 7: {
                wchar_t groupname[256];
                std::wcout << L"Введите имя группы для удаления: ";
                std::wcin.getline(groupname, 256);
                groupManager.DeleteGroup(groupname);
                break;
            }
                
            case 8: {
                if (privilegeManager.EnablePrivilege(SE_DEBUG_NAME)) {
                    std::wcout << L"Привилегия SeDebugPrivilege успешно включена\n";
                } else {
                    std::wcout << L"Не удалось включить SeDebugPrivilege. "
                              << L"Убедитесь, что программа запущена от администратора\n";
                }
                break;
            }
                
            case 0:
                std::wcout << L"Выход из программы\n";
                break;
                
            default:
                std::wcout << L"Неверный выбор\n";
                break;
        }
    }
    
    return 0;
}