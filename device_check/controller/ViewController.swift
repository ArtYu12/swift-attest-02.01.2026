import UIKit

class ViewController: UIViewController {
    
    override func viewDidLoad() {
        super.viewDidLoad()
        
        if !UserDefaults.standard.bool(forKey: "isDeviceRegistered") {
            registerDevice()
        }
    }
    
    private func registerDevice() {
        let serverChallenge = "server-generated-challenge-\(UUID().uuidString)"
        
        AppAttestManager.shared.attestDevice(challenge: serverChallenge) { result in
            DispatchQueue.main.async {
                switch result {
                case .success(let message):
                    print("Успешная регистрация: \(message)")
                    UserDefaults.standard.set(true, forKey: "isDeviceRegistered")
                    
                case .failure(let error):
                    print("Ошибка регистрации: \(error.localizedDescription)")
                }
            }
        }
    }
    
    @IBAction func makeSecureRequest(_ sender: UIButton) {
        let parameters = [
            "action": "get_user_data",
            "userId": "user123"
        ]
        
        AppAttestManager.shared.sendSecureRequest(endpoint: "/user/profile",
                                                 parameters: parameters) { result in
            DispatchQueue.main.async {
                switch result {
                case .success(let data):
                    if let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                        print("Ответ сервера: \(json)")
                    }
                    
                case .failure(let error):
                    print("Ошибка запроса: \(error.localizedDescription)")
                }
            }
        }
    }
}
