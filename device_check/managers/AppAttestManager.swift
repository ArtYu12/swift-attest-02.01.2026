import CryptoKit
import DeviceCheck
import Foundation

class AppAttestManager {
    static let shared = AppAttestManager()
    private let service = DCAppAttestService.shared
    private let keyIdKey = "appAttestKeyId"
    private let serverBaseURL = "https://your-server.com/api"
    
    private init() {}
    
    // MARK: - Первичная регистрация устройства
    
    /// Шаг 1: Генерация ключевой пары и аттестация
    func attestDevice(challenge: String, completion: @escaping (Result<String, Error>) -> Void) {
        // Проверяем, что сервис доступен
        guard service.isSupported else {
            completion(.failure(NSError(domain: "AppAttest", code: -1,
                                       userInfo: [NSLocalizedDescriptionKey: "App Attest не поддерживается"])))
            return
        }
        
        // Генерируем ключ
        service.generateKey { [weak self] keyId, error in
            if let error = error {
                completion(.failure(error))
                return
            }
            
            guard let keyId = keyId else {
                completion(.failure(NSError(domain: "AppAttest", code: -2,
                                           userInfo: [NSLocalizedDescriptionKey: "Не удалось сгенерировать ключ"])))
                return
            }
            
            // Сохраняем keyId локально
            UserDefaults.standard.set(keyId, forKey: self?.keyIdKey ?? "keyId")
            
            // Запрашиваем аттестацию от Apple
            self?.attestKey(keyId: keyId, challenge: challenge, completion: completion)
        }
    }
    
    /// Шаг 2: Получение attestation object от Apple
    private func attestKey(keyId: String, challenge: String,
                          completion: @escaping (Result<String, Error>) -> Void) {
        guard let challengeData = challenge.data(using: .utf8) else {
            completion(.failure(NSError(domain: "AppAttest", code: -3,
                                       userInfo: [NSLocalizedDescriptionKey: "Неверный challenge"])))
            return
        }
        
        service.attestKey(keyId, clientDataHash: Data(SHA256.hash(data: challengeData))) { attestation, error in
            if let error = error {
                completion(.failure(error))
                return
            }
            
            guard let attestation = attestation else {
                completion(.failure(NSError(domain: "AppAttest", code: -4,
                                           userInfo: [NSLocalizedDescriptionKey: "Аттестация не получена"])))
                return
            }
            
            // Отправляем attestation на сервер (Base64 для передачи)
            let attestationBase64 = attestation.base64EncodedString()
            self.sendAttestationToServer(attestationBase64, keyId: keyId, completion: completion)
        }
    }
    
    /// Шаг 3: Отправка attestation на сервер
    private func sendAttestationToServer(_ attestation: String, keyId: String,
                                        completion: @escaping (Result<String, Error>) -> Void) {
        guard let url = URL(string: "\(serverBaseURL)/register") else { return }
        
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        
        let body: [String: Any] = [
            "attestation": attestation,
            "keyId": keyId,
            "challenge": "server-generated-challenge-12345" // В реальности получаем с сервера
        ]
        
        request.httpBody = try? JSONSerialization.data(withJSONObject: body)
        
        URLSession.shared.dataTask(with: request) { data, response, error in
            if let error = error {
                completion(.failure(error))
                return
            }
            
            // Обрабатываем ответ сервера
            if let httpResponse = response as? HTTPURLResponse, httpResponse.statusCode == 200 {
                completion(.success("Устройство успешно аттестовано"))
            } else {
                completion(.failure(NSError(domain: "AppAttest", code: -5,
                                           userInfo: [NSLocalizedDescriptionKey: "Сервер отклонил аттестацию"])))
            }
        }.resume()
    }
    
    // MARK: - Генерация ассерций для запросов
    
    /// Генерация assertion для защищенного запроса
    func generateAssertion(forRequestData requestData: Data,
                          completion: @escaping (Result<(assertion: String, keyId: String), Error>) -> Void) {
        // Получаем сохраненный keyId
        guard let keyId = UserDefaults.standard.string(forKey: keyIdKey) else {
            completion(.failure(NSError(domain: "AppAttest", code: -6,
                                       userInfo: [NSLocalizedDescriptionKey: "KeyId не найден"])))
            return
        }
        
        // Хэшируем данные запроса
        let clientDataHash = Data(SHA256.hash(data: requestData))
        
        // Генерируем assertion
        service.generateAssertion(keyId, clientDataHash: clientDataHash) { assertion, error in
            if let error = error {
                completion(.failure(error))
                return
            }
            
            guard let assertion = assertion else {
                completion(.failure(NSError(domain: "AppAttest", code: -7,
                                           userInfo: [NSLocalizedDescriptionKey: "Не удалось сгенерировать assertion"])))
                return
            }
            
            let assertionBase64 = assertion.base64EncodedString()
            completion(.success((assertionBase64, keyId)))
        }
    }
    
    /// Пример: Отправка защищенного запроса с assertion
    func sendSecureRequest(endpoint: String, parameters: [String: Any],
                          completion: @escaping (Result<Data, Error>) -> Void) {
        // 1. Подготавливаем данные запроса
        let requestBody: [String: Any] = [
            "endpoint": endpoint,
            "parameters": parameters,
            "timestamp": Date().timeIntervalSince1970
        ]
        
        guard let requestData = try? JSONSerialization.data(withJSONObject: requestBody) else {
            completion(.failure(NSError(domain: "AppAttest", code: -8,
                                       userInfo: [NSLocalizedDescriptionKey: "Неверные параметры запроса"])))
            return
        }
        
        // 2. Генерируем assertion
        generateAssertion(forRequestData: requestData) { [weak self] result in
            switch result {
            case .success((let assertion, let keyId)):
                // 3. Отправляем запрос с assertion
                self?.sendRequestWithAssertion(requestData: requestData,
                                              assertion: assertion,
                                              keyId: keyId,
                                              completion: completion)
            case .failure(let error):
                completion(.failure(error))
            }
        }
    }
    
    private func sendRequestWithAssertion(requestData: Data, assertion: String, keyId: String,
                                         completion: @escaping (Result<Data, Error>) -> Void) {
        guard let url = URL(string: "\(serverBaseURL)/secure-endpoint") else { return }
        
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        
        // Добавляем assertion в заголовки
        request.setValue(assertion, forHTTPHeaderField: "X-App-Attest-Assertion")
        request.setValue(keyId, forHTTPHeaderField: "X-App-Attest-KeyId")
        
        // Тело запроса
        request.httpBody = requestData
        
        URLSession.shared.dataTask(with: request) { data, response, error in
            if let error = error {
                completion(.failure(error))
                return
            }
            
            if let data = data {
                completion(.success(data))
            } else {
                completion(.failure(NSError(domain: "AppAttest", code: -9,
                                           userInfo: [NSLocalizedDescriptionKey: "Нет данных в ответе"])))
            }
        }.resume()
    }
}
